"""
Enhanced rate limiting system with Redis-backed sliding window algorithm.

Features:
- Sliding window algorithm (more accurate than fixed window)
- Rate limit headers (X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset)
- Retry-After header for 429 responses
- Per-IP and per-user rate limiting
- Configurable limits and windows
- FastAPI middleware for automatic application
"""
import time
import threading
import uuid
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Dict, Mapping, Optional, Tuple

from functools import wraps

from fastapi import Request, HTTPException, status
from app.core.true_end import TrueEndMiddleware
from starlette.responses import JSONResponse

from app.core.database import redis_client, redis_probe_ping

import logging

logger = logging.getLogger(__name__)

API_RATE_LIMIT_CLASSES = ("default", "auth", "upload", "upload_chunk", "download", "poll", "call")
API_RATE_LIMIT_MAX_REQUESTS = 1_000_000
API_RATE_LIMIT_MAX_WINDOW_SECONDS = 86_400

# What may be SAVED for a class, on the Settings pages: at least this many requests, over a window of a minute at most.
# These limits count everybody's requests, the administrators' too. One request a day, saved by mistake or on purpose,
# shut the whole vault, and nobody could take it back: the page that would was refused with the rest. So a saved value
# always leaves room to open a page, sign in with a second factor and put a limit right, and whoever is over one waits
# a minute at most. A value outside these is refused when it is saved, and one that a release before 0.41.0 took is read
# as the same number of requests a minute, but never as fewer than these (saved_api_pair). The deployment's
# (RATE_LIMIT_API_* in .env) keeps the whole range above: whoever writes .env can also change it back.
#
# Counted in a browser, 0.41.0. An administrator, on the administration: the page before signing in 4 default and 1
# auth; signing in with a code from an app 41 default, 4 auth and 2 poll; opening Settings 13 default; saving a limit 2
# default. Together 60 default, 5 auth and 2 poll; opening the page afresh in between, 44 default, 3 auth and 2 poll
# more. A person, on the web: signing in 33 default, 4 auth and 1 poll in all, the page opened afresh 33, 3 and 1. A
# page left open reads the poll class once or twice a minute, Activity more often. What a page asks as it opens, before
# anybody signed in, is counted in the poll class by address (OPENING_PATHS, four each): its least lets 75 people behind
# one address open the vault in a minute. The other classes are people's files and calls: ten small files up in a minute
# (two requests each), 3 GB in pieces of 5 MB, a file a second down, and what one person sends in the first minute of a
# call.
API_RATE_LIMIT_SAVED_MIN = MappingProxyType({
    "default": 100, "auth": 10, "upload": 20, "upload_chunk": 600, "download": 60, "poll": 300, "call": 300})
API_RATE_LIMIT_SAVED_MAX_WINDOW_SECONDS = 60


@dataclass(frozen=True)
class RateLimitRule:
    limit: int
    window: int


# People's profile photos, for each account, in a bucket of their own: a page asks for one for each person it shows, and
# however many those are, they never use up what the page reads on a timer. Over it, a page keeps the initials.
PHOTO_RULE = RateLimitRule(limit=600, window=60)


# GET endpoints the UI POLLS on a timer (or fetches in bursts) — security events, notifications, rooms' unread counts,
# audit, and the Activity page's list and summary, which it re-reads as events arrive. They get their
# own lenient bucket so normal polling + browsing never trips the shared "default" bucket. Matched
# exactly (path already stripped of any trailing slash).
POLL_GET_PATHS = frozenset({
    "/audit/events", "/audit/log",
    "/notifications", "/notifications/unread-count", "/rooms/unread",
    "/activity/events", "/activity/summary", "/activity/now",
    "/api/security/metrics", "/api/security/alerts", "/api/monitoring/metrics",
})


# A call's signalling, the messages about its keys and its keep-alive, for a two-person call and a group call: POST
# /chat/calls/{id}/signal, /keys and /alive, POST /chat/group-calls/{id}/signal, /keys and /alive. A group call is a mesh: each person negotiates with each other
# one (a description and a dozen or so network candidates each way, again at each renegotiation), so a six-person call
# sends a few hundred signals a person in its first minute, and where people come and go the page that makes the call's
# secret sends one for each change. In the default class, at one hundred a minute for each
# account and shared with everything else the page asks, they were refused (429) and the call never connected. They
# get a class of their own, for signed-in requests only (RateLimitMiddleware.dispatch counts one without a valid
# token in the default class, by address, as before), and each route still counts its own requests for each account
# (app/core/calls.py: SIGNAL_LIMIT, ALIVE_LIMIT), refusing past them.
CALL_POST_ACTIONS = frozenset({"signal", "keys", "alive"})
CALL_POST_KINDS = frozenset({"calls", "group-calls"})


# Paths the general-API rate-limit middleware never counts a GET or HEAD of (health check + API docs): any other method
# may carry a body, which is held in memory until it is whole. Defined once here so the middleware default and any test
# that reasons about it read the SAME list and cannot drift apart.
RATE_LIMIT_EXCLUDE_PATHS = ("/docs", "/openapi.json", "/redoc", "/health")


# What the sign-in page reads each time it is opened: how one signs in here. It takes no password and tries nothing, so
# it is counted as any other read. Counted with the sign-ins, which go by address and ten a minute, it took half of them:
# in an office behind one address the sixth person of a minute was refused.
SIGN_IN_PAGE_PATH = "/auth/policy"


# The pages a browser opens by their address: the web app's, the recording notice, and a note's, a file's and an upload
# link's (/l/{token}, /p/{token}, /u/{token}: one file for every token, which the server does not look at). Each answer
# is a file of static/, as it stands, so a page is counted as little as the scripts and styles it names. Refused, it
# showed a person the refusal's JSON in its place, with nothing on it to go on from. A page of another text would not
# do: whoever checks the vault's pages against its release's list takes any page not on it for a changed vault.
PAGES = frozenset({"/", "/recording"})
LINK_PAGES = frozenset({"l", "p", "u"})

# What the web app's page asks as it opens, before anybody signed in, to show the sign-in form. The same for everybody,
# and none takes a password or a link's token to try. People behind one address share the budget of requests without a
# sign-in: with the page and these in the default class, a hundred a minute, the twenty-first person of a minute was
# refused. So without a sign-in they are counted in the poll class (six hundred a minute), by address, and with one as
# before, for the account. The page asks again by itself when one is refused.
OPENING_PATHS = frozenset({"/branding", "/info", "/features", SIGN_IN_PAGE_PATH})


def is_page(method: str, path: str) -> bool:
    """Whether a request is for one of the pages (PAGES, LINK_PAGES)."""
    if (method or "").upper() not in ("GET", "HEAD"):
        return False
    parts = (path or "/").split("/")
    return path in PAGES or len(parts) == 3 and not parts[0] and parts[1] in LINK_PAGES and bool(parts[2])


def is_opening(method: str, path: str) -> bool:
    """Whether a request is one the page makes as it opens (OPENING_PATHS)."""
    return (method or "").upper() == "GET" and (path or "/").rstrip("/") in OPENING_PATHS


def classify_api_rate_limit(method: str, path: str) -> str:
    """Return one general-API class with auth > upload(_chunk) > download > poll > call > default precedence.

    Auth covers every /auth route plus logout (the web app's sign-out at the auth budget in a bucket
    of its own: SIGN_OUT_BUCKET, below), but for what the sign-in page reads as it loads (SIGN_IN_PAGE_PATH) and
    the way back from an identity provider (is_provider_callback). A
    resumable upload's per-CHUNK PUTs go to their own
    high-limit `upload_chunk` bucket (one upload is dozens–thousands of requests, so they must NOT
    share the small operation-level `upload` bucket used for init/complete — that throttled large
    files mid-transfer). Download covers the file-content GET. Poll covers the timer-polled read
    endpoints. Photo covers the picture of a person (PHOTO_RULE, a fixed budget). Call covers a
    call's signalling, keys and keep-alive (CALL_POST_ACTIONS), counted so only for a signed-in request
    (RateLimitMiddleware.dispatch). Everything else is default; method checks prevent lookalike
    paths changing class.
    """
    method = (method or "").upper()
    path = (path or "/").rstrip("/") or "/"
    if method == "GET" and path == SIGN_IN_PAGE_PATH:
        return "default"
    if is_provider_callback(method, path):
        return "poll"
    if path == "/auth" or path.startswith("/auth/") or path == "/api/logout":
        return "auth"

    parts = path.strip("/").split("/")
    if parts[:1] == ["vaults"]:
        if method == "POST" and len(parts) == 3 and parts[2] in {"files", "uploads"}:
            return "upload"
        if (
            method == "PUT"
            and len(parts) == 6
            and parts[2] == "uploads"
            and parts[4] == "chunks"
        ):
            return "upload_chunk"   # each chunk PUT — high-volume, its own bucket
        if (
            method == "POST"
            and len(parts) == 5
            and parts[2] == "uploads"
            and parts[4] == "complete"
        ):
            return "upload"
        if (
            method == "GET"
            and len(parts) == 5
            and parts[2] == "files"
            and parts[4] == "download"
        ):
            return "download"
    if method == "GET" and path in POLL_GET_PATHS:
        return "poll"
    if method == "GET" and len(parts) == 4 and parts[0] == "people" and parts[2] == "photo":
        return "photo"
    if (method == "POST" and len(parts) == 4 and parts[0] == "chat" and parts[1] in CALL_POST_KINDS
            and parts[2] and parts[3] in CALL_POST_ACTIONS):
        return "call"
    return "default"


# The web app's sign-out, POST /auth/sign-out. It is in the auth class, at that class's limit and window, but it
# is counted in a bucket of its own (SIGN_OUT_BUCKET), by the session its token names whether or not the token has
# expired (RateLimitMiddleware._get_client_identifier: SIGN_OUT_SESSION_PREFIX and the session's hash); a token
# that names no session (one this server did not sign, a second-factor pending token, none) is counted by address,
# in that bucket too. Sign-outs come in bursts that are nobody's abuse: every tab of a session signs out at the
# same moment, a session that has run out is signed out with its expired token, and the person signs in again from
# the same address a moment later. Counted with the sign-ins, by address (an expired token names no one to the
# other readers), those sign-outs used up that sign-in. Counted by the account, the sign-outs sent with any token
# the server ever signed for it (one that has run out, one already signed out, a temporary credential's, whose
# account is its owner's) used up the sign-out of the account's other sessions, which then stayed valid. By the
# session, they use up only that session's own.
SIGN_OUT_PATH = "/auth/sign-out"
SIGN_OUT_BUCKET = "auth_sign_out"
SIGN_OUT_SESSION_PREFIX = "session:"


# An identity provider's back-channel logout, POST /auth/sso/{provider}/backchannel-logout. It is not counted in the
# auth class's bucket at all. That bucket is one per address for every /auth route, at the limit of a sign-in
# form (ten a minute by default), and a provider sends its logouts from one address: when an administrator there
# signs many people out, or ten people sign out within a minute, every later logout was answered 429 here, before
# its route ran. The provider is not asked to send again and mostly does not, so those sessions stayed. Anybody
# sending from the provider's address (the same office network, another tenant of a hosted provider) could use
# the allowance up with requests to any /auth route. The route counts its logouts itself, in a bucket for each
# provider and source and one for every address with no provider behind it (app/api/sso_router.py,
# LOGOUT_LIMIT), fails closed without the limiter, and leaves a trace of a logout it turns away.
def is_provider_logout_request(method: str, path: str) -> bool:
    """Whether a request is an identity provider's back-channel logout (method and path as the middleware reads
    them)."""
    parts = ((path or "/").rstrip("/") or "/").split("/")
    return ((method or "").upper() == "POST" and len(parts) == 5
            and parts[:3] == ["", "auth", "sso"] and bool(parts[3]) and parts[4] == "backchannel-logout")


# A sign-in the browser makes by itself through an identity provider (app/services/quiet_sign_in.py): its start and its
# finish. Not counted in the auth class's bucket either: a company opens its vault from one address in the morning, and
# at ten a minute the fourth person would have used up everybody's sign-ins, with nothing pressed. Both routes count
# themselves, in buckets of their own, and fail closed without the limiter.
def is_quiet_sign_in_request(method: str, path: str) -> bool:
    """Whether a request is the start or the finish of such a sign-in (method and path as the middleware reads them)."""
    parts = ((path or "/").rstrip("/") or "/").split("/")
    return ((method or "").upper() == "POST" and len(parts) == 5 and parts[:3] == ["", "auth", "sso"]
            and bool(parts[3]) and (parts[4] == "quiet" or parts[3:] == ["quiet", "finish"]))


def is_provider_callback(method: str, path: str) -> bool:
    """Whether a request is a browser on its way back from an identity provider, GET /auth/sso/{provider}/callback. It
    is a page a person is brought to, and takes nothing to try: a state nobody can guess, spent at its first use, whose
    start was counted. Refused, it showed the refusal's JSON in place of the vault. So it is counted with what the page
    asks as it opens (OPENING_PATHS), and not with the sign-ins of everybody behind the address."""
    parts = ((path or "/").rstrip("/") or "/").split("/")
    return ((method or "").upper() == "GET" and len(parts) == 5
            and parts[:3] == ["", "auth", "sso"] and bool(parts[3]) and parts[4] == "callback")


def is_sign_out_request(method: str, path: str) -> bool:
    """Whether a request is the web app's sign-out (method and path as classify_api_rate_limit reads them)."""
    return (method or "").upper() == "POST" and ((path or "/").rstrip("/") or "/") == SIGN_OUT_PATH


def sign_out_session_of(token: str) -> Optional[str]:
    """Who a sign-out sent with `token` is counted against: SIGN_OUT_SESSION_PREFIX and the hash of the session the
    token names (the hash the server keeps of it, as in active_sessions and denylist:session:*), for a token this
    server signed that names one, expired or not (verify_access_token_for_sign_out, as the route reads it). None for
    any other token: one this server did not sign, one over the length limit, a second-factor pending token (it
    names no session), garbage."""
    from app.core.security import verify_access_token_for_sign_out
    from app.core.session_hash_utils import hash_session_token
    payload = verify_access_token_for_sign_out(token)
    session_token = payload.get("session_token") if isinstance(payload, dict) else None
    if not isinstance(session_token, str) or not session_token:
        return None
    return SIGN_OUT_SESSION_PREFIX + hash_session_token(session_token)


def _saved(value, most: int) -> int:
    """``value`` when it is a number that some release took for a class, else 0: nothing saved."""
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 < value <= most else 0


def saved_api_pair(category: str, limit: object, window: object, fallback: RateLimitRule) -> Tuple[int, int]:
    """What the saved ``limit`` and ``window`` of a class count as, (limit, window), each 0 where the deployment's own
    (``fallback``) is used.

    A limit says nothing without its window, so the two are judged together, with the deployment's half where one is
    not saved. Within the bounds of a save (API_RATE_LIMIT_SAVED_MIN, API_RATE_LIMIT_SAVED_MAX_WINDOW_SECONDS) they
    are what they say. Outside, both are replaced: they are read as the same number of requests a minute, or as the
    least that may be saved where that is more. So a limit over an hour, which a release before 0.41.0 took, lets no
    more through than it did but for that least, and nobody waits longer than a minute. Taken one by one, a limit
    meant for an hour was applied to a minute, and one meant for a minute to the hour of the deployment's window."""
    limit = _saved(limit, API_RATE_LIMIT_MAX_REQUESTS)
    window = _saved(window, API_RATE_LIMIT_MAX_WINDOW_SECONDS)
    if not limit and not window:
        return 0, 0
    minute, least = API_RATE_LIMIT_SAVED_MAX_WINDOW_SECONDS, API_RATE_LIMIT_SAVED_MIN[category]
    over = window or fallback.window
    if over <= minute and (not limit or limit >= least):
        return limit, window
    a_minute = (limit or fallback.limit) * minute // max(1, over)
    return min(max(least, a_minute), API_RATE_LIMIT_MAX_REQUESTS), minute


def resolve_api_rate_limit_policy(
    defaults: Mapping[str, RateLimitRule],
    overrides: Mapping[str, object] | None,
) -> Mapping[str, RateLimitRule]:
    """The limits in force: each class's saved limit and window as saved_api_pair reads the two, the deployment's
    where nothing is saved."""
    overrides = overrides if isinstance(overrides, Mapping) else {}
    resolved = {}
    for category in API_RATE_LIMIT_CLASSES:
        fallback = defaults[category]
        limit, window = saved_api_pair(category, overrides.get(f"rate_limit_api_{category}"),
                                       overrides.get(f"rate_limit_api_{category}_window"), fallback)
        resolved[category] = RateLimitRule(limit or fallback.limit, window or fallback.window)
    return MappingProxyType(resolved)


class ApiRateLimitPolicyCache:
    """Bounded DB refresh plus immediate same-process replacement after Settings writes."""

    def __init__(
        self,
        defaults: Mapping[str, RateLimitRule],
        loader: Callable[[], Mapping[str, object]],
        *,
        ttl_seconds: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._defaults = MappingProxyType(dict(defaults))
        self._loader = loader
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._policy = resolve_api_rate_limit_policy(self._defaults, {})
        self._expires_at = 0.0

    def get(self) -> Mapping[str, RateLimitRule]:
        now = self._clock()
        with self._lock:
            if now < self._expires_at:
                return self._policy
            try:
                loaded = self._loader()
            except Exception:  # noqa: BLE001 - keep serving the last known bounded policy
                logger.warning("Could not refresh the API rate-limit policy; using last known values")
            else:
                self._policy = resolve_api_rate_limit_policy(self._defaults, loaded)
            self._expires_at = now + self._ttl_seconds
            return self._policy

    def replace(self, overrides: Mapping[str, object]) -> None:
        with self._lock:
            self._policy = resolve_api_rate_limit_policy(self._defaults, overrides)
            self._expires_at = self._clock() + self._ttl_seconds


class RateLimitExceeded(Exception):
    """Exception raised when rate limit is exceeded."""
    def __init__(self, message: str, retry_after: int, limit: int, remaining: int = 0):
        self.message = message
        self.retry_after = retry_after
        self.limit = limit
        self.remaining = remaining
        super().__init__(self.message)


def retry_after_seconds(reset_time, window, now=None) -> int:
    """The Retry-After for a caller that IS over the limit: seconds until the window resets, never
    less than 1 and never more than the window.

    The floor: the reset can already be in the past by the time it is read -- the window expired
    between the store's answer and this line, or the clocks differ -- and a client told "0", or a
    NEGATIVE number, is being told something malformed (RFC 9110 delta-seconds is non-negative) and
    may do anything with it. One second is the smallest honest answer. The cap: a reset further
    away than one whole window is a clock artefact, not a wait the client owes. Every emission of
    Retry-After in this codebase goes through here; the four in this module used to disagree three
    different ways (floor 0 capped, floor 1 uncapped, no clamp at all, and a tuple arm).
    """
    now = time.time() if now is None else now
    return max(1, min(int(window), int(reset_time) - int(now)))


class RateLimiterUnavailable(Exception):
    """Raised when the Redis backing store is unavailable AND the caller asked to
    fail closed (``fail_open=False``).

    General API traffic fails OPEN on a Redis outage (availability over a brief
    throttling gap). Security-sensitive auth paths must NOT silently stop
    throttling, so they pass ``fail_open=False`` and catch this to fall back to a
    durable DB-backed throttle instead of waving the request through."""
    pass


# --- Redis circuit breaker -------------------------------------------------
# Paying the Redis socket timeout on EVERY request during an outage makes the whole server crawl (and
# the timeout does not even bound DNS: a dead host can stall getaddrinfo for seconds per call). So
# after the first failure we OPEN the breaker and skip Redis entirely: the fail-closed auth path
# drops to its DB fallback at once, and fail-open traffic is not delayed. That FIRST failing call
# still pays one socket timeout to discover the outage -- the unavoidable one: it is paid ONCE PER
# OUTAGE (at discovery), not once per cooldown, which is the recurring stall this design removes.
#
# Closing it must NOT be a timer. If the breaker simply lapsed after a cooldown, the first foreground
# caller to touch Redis afterwards -- typically RateLimitMiddleware.dispatch's synchronous check, ON
# the event loop, on every route -- would pay the socket timeout again to rediscover an ongoing
# outage, freezing the server for ~one timeout every cooldown, for everyone. Instead a single
# BACKGROUND daemon thread heals the breaker: while open it waits a cooldown, pings Redis on its own
# short-timeout connection, and closes the breaker only on success (else it stays open and tries
# again). No foreground request ever pays the discovery stall; the server recovers while idle rather
# than on a victim request; and a plain sleep is enough for a caller to wait the breaker out. It is a
# thread (not an event-loop task) so the API and the SFTP process behave the same, one OWNER per
# process (guarded by a lock; a hung one is replaced, see _cb_is_open), and a daemon so process
# shutdown never waits on it. Process-local state.
_CB_FAIL_THRESHOLD = 1
# Cooldown the breaker stays open before each health probe. Long enough to outlast a burst, short
# enough that rate limiting resumes promptly once Redis recovers.
_CB_COOLDOWN_SECONDS = 10
# The probe's own timeout, kept short so the background thread never lingers -- independent of the
# main client's (longer) socket timeout for real work.
_CB_PROBE_TIMEOUT_SECONDS = 1.0
_cb_consecutive_failures = 0
_cb_open = False                 # True while the breaker is skipping Redis
_cb_lock = threading.Lock()      # guards the open flag, the failure count, the probe slot and the stamp
_cb_probe_thread = None          # the probe thread that OWNS the slot while open, else None/dead
_cb_probe_threads: list = []     # every probe thread started and not yet seen dead (bounds replacements)
_cb_last_attempt_at = 0.0        # MONOTONIC stamp: when the owning probe last tried / the breaker opened
_cb_probe_cap_logged = False     # the replacement cap has been logged for this open period
# The breaker has no timer and the probe is its only closer, and while open no foreground caller
# records failures -- so ANY state of "open with no working probe" is permanent, not transient. That
# can arise three ways: a Thread.start() that raised (thread exhaustion), a probe hung inside a
# connect whose DNS lookup the socket timeout does not bound, or a failure racing the probe's exit.
# The exit race is fixed structurally (see _cb_probe_loop); the other two are covered by a STATE
# backstop rather than a patch per path: every probe attempt stamps _cb_last_attempt_at, and if the
# breaker is open with no attempt in a long while, _cb_is_open unwedges it -- by starting a probe,
# NEVER by letting a foreground caller touch Redis. The foreground client's connect is as unbounded
# as the probe's (the resolver runs before the socket timeout applies), so a foreground re-probe
# would have been the very on-loop stall this design exists to remove, once per stale period. So
# the whole "cannot wedge open" property now rests on being able to START a thread: every stale
# period either a live probe attempts, or a new one is started; a start that raises is retried next
# period. Kept well above the cooldown so a healthy probe (which stamps every cooldown, even against
# a down Redis) never trips it.
_CB_PROBE_STALE_SECONDS = 6 * _CB_COOLDOWN_SECONDS
# A probe stuck in a hung connect is ALIVE, so it is replaced rather than restarted: a new thread
# takes the slot and the stuck one, no longer the owner, exits by itself when it finally wakes. Each
# stale period that still finds the owner stuck would start another, so under an hour-long resolver
# hang that is a leak with no ceiling -- every one parked in the same getaddrinfo, each holding a
# socket attempt, all racing on the lock when they wake. This is the ceiling: a replacement starts
# only while fewer than this many probe threads are alive (enough to cover one hung generation);
# past it the breaker keeps skipping and logs once. A leak with a ceiling, not a self-cleaning one.
_CB_MAX_PROBE_THREADS = 3


def _cb_monotonic() -> float:
    """The clock the staleness stamp is written and compared with: monotonic, so a wall-clock step
    (NTP, a VM resume) can neither fake a stale probe -- which would start a needless replacement --
    nor hide a dead one for the length of a backward jump. The callers' ``now`` is wall-clock and
    drives the sliding-window arithmetic only. One function so every writer of the stamp and its one
    reader share a source; a test may replace it."""
    return time.monotonic()


def _cb_live_probe_threads_locked() -> list:
    """Prune the probe threads seen dead and return the live ones. The caller holds ``_cb_lock``."""
    _cb_probe_threads[:] = [t for t in _cb_probe_threads if t.is_alive()]
    return list(_cb_probe_threads)


def _cb_is_open(now: float) -> bool:
    """Whether to skip Redis right now. ``now`` (wall-clock) is accepted for the call sites' sake and
    is NOT what staleness is judged by -- see :func:`_cb_monotonic`.

    Fast path: the background probe, not the caller, closes the breaker, so no foreground request
    touches the socket to rediscover an outage -- and that holds on EVERY path: this never returns
    False while the breaker is open. But an "open with no working probe" state would be permanent
    (see the module note), so when the breaker has been open with no probe attempt for longer than
    ``_CB_PROBE_STALE_SECONDS`` this unwedges it, still skipping: it restarts a probe that has died
    or never started, or -- if the owning probe is alive but stuck (a hung connect) -- starts a
    REPLACEMENT into the slot, bounded by ``_CB_MAX_PROBE_THREADS``. The stamp is reset so only one
    caller acts per period; a start that raised leaves the slot as it was, and the next period tries
    again."""
    global _cb_probe_thread, _cb_last_attempt_at, _cb_probe_cap_logged
    if not _cb_open:
        return False
    mono = _cb_monotonic()
    if mono - _cb_last_attempt_at <= _CB_PROBE_STALE_SECONDS:
        return True
    with _cb_lock:
        if not _cb_open:
            return False
        if mono - _cb_last_attempt_at <= _CB_PROBE_STALE_SECONDS:
            return True  # another caller refreshed the stamp while we waited on the lock
        _cb_last_attempt_at = mono  # only one caller acts per stale period
        if _cb_probe_thread is None or not _cb_probe_thread.is_alive():
            # The probe died or never started: restart it (start errors are swallowed inside
            # _cb_ensure_probe_locked, which leaves the slot None to retry) and keep skipping.
            _cb_probe_thread = None
            _cb_ensure_probe_locked()
            return True
        # The owning probe is alive but has not attempted in a stale period -- it is stuck (e.g. a
        # hung DNS lookup). Replace it, within the ceiling; never let a caller re-probe in the
        # foreground.
        if len(_cb_live_probe_threads_locked()) >= _CB_MAX_PROBE_THREADS:
            if not _cb_probe_cap_logged:
                _cb_probe_cap_logged = True
                logger.warning("rate-limiter breaker probe appears stuck and the replacement ceiling "
                               "(%d threads) is reached; skipping Redis until one recovers",
                               _CB_MAX_PROBE_THREADS)
            return True
        logger.warning("rate-limiter breaker probe appears stuck; starting a replacement probe")
        _cb_start_probe_locked()
        return True


def redis_circuit_open() -> bool:
    """Return whether this process is currently skipping Redis after a backend failure."""
    return _cb_is_open(time.time())


def _cb_record_success() -> None:
    """Redis is proven healthy (a live op, or the background probe, succeeded): close the breaker."""
    global _cb_consecutive_failures, _cb_open, _cb_probe_cap_logged
    with _cb_lock:
        _cb_consecutive_failures = 0
        _cb_open = False
        _cb_probe_cap_logged = False


def _cb_record_failure(now: float) -> None:
    """Record a Redis failure; open the breaker and start the background probe once the threshold is
    hit. Stamps the staleness clock on opening so the backstop starts counting even if the probe
    never runs (a start that raised); `now` otherwise does not drive recovery -- the probe does."""
    global _cb_consecutive_failures, _cb_open, _cb_last_attempt_at
    with _cb_lock:
        _cb_consecutive_failures += 1
        if _cb_consecutive_failures >= _CB_FAIL_THRESHOLD:
            if not _cb_open:
                _cb_last_attempt_at = _cb_monotonic()
            _cb_open = True
            _cb_ensure_probe_locked()


def _cb_ensure_probe_locked() -> None:
    """Start the background probe thread if the slot is empty. The caller holds ``_cb_lock``.

    Keys on the slot being None -- which only a cleanly exiting probe sets, under this same lock --
    NOT on ``is_alive()``. A thread stays alive for a moment after it has decided to exit; a failure
    racing into that window must still get a probe, and the None slot (set atomically with the exit
    decision) is the one consistent signal for "no probe is running or about to"."""
    if _cb_probe_thread is not None:
        return
    _cb_start_probe_locked()


def _cb_start_probe_locked() -> bool:
    """Start a probe thread and make it the slot's owner, superseding whatever was there. The caller
    holds ``_cb_lock``; the new thread's first act is to take that same lock, so it cannot observe
    the slot before it is written. Returns False, with the slot untouched, if the start raised."""
    global _cb_probe_thread
    thread = threading.Thread(target=_cb_probe_loop, name="redis-cb-probe", daemon=True)
    try:
        thread.start()
    except Exception:  # noqa: BLE001 — thread exhaustion must not escape into the request path
        # Leave the slot as it was so this never wedges: the next failure, or the staleness backstop
        # in _cb_is_open, retries the start rather than the breaker sitting open with no probe.
        logger.warning("rate-limiter breaker probe thread could not be started; will retry")
        return False
    _cb_probe_thread = thread
    _cb_probe_threads.append(thread)
    return True


def _cb_ping() -> None:
    """Ping Redis on the dedicated short-timeout connection; raise on failure. A seam for tests."""
    redis_probe_ping(_CB_PROBE_TIMEOUT_SECONDS)


def _cb_probe_sleep(seconds: float) -> None:
    """The probe's wait between attempts. A seam so a test can drive the loop without real time."""
    time.sleep(seconds)


def _cb_probe_post_success() -> None:
    """Runs right after a probe records success, before the loop re-checks the breaker. A no-op in
    production; a seam so a test can inject a failure into the exact window this design closes."""


def _cb_probe_attempt() -> bool:
    """One probe attempt: ping Redis; on success close the breaker and return True, else return
    False (the breaker stays open). Split out from the loop so a test can drive one attempt.

    Stamps the staleness clock before the ping, so a probe that then hangs inside the ping (a connect
    whose DNS lookup the socket timeout does not bound) still lets _cb_is_open notice it went stale.
    Only the slot's OWNER stamps: a superseded probe that finally wakes must not refresh the clock,
    or one hung generation waking once per period could hold the backstop off forever. Its SUCCESS is
    still recorded -- a ping that succeeded now is current news, whoever ran it."""
    global _cb_last_attempt_at
    with _cb_lock:
        if _cb_probe_thread is None or _cb_probe_thread is threading.current_thread():
            _cb_last_attempt_at = _cb_monotonic()
    try:
        _cb_ping()
    except Exception:
        return False
    _cb_record_success()
    _cb_probe_post_success()
    return True


def _cb_probe_loop() -> None:
    """Background: while the breaker is open, wait a cooldown then probe Redis; close on success and
    exit, else stay open and try again. One per process, daemon.

    The exit decision and the thread slot move together under ``_cb_lock``: the loop leaves ONLY by
    finding the breaker closed while holding the lock, and clears the slot in the same critical
    section. So a failure that races in just after a probe's success re-opened the breaker either (a)
    runs before this check and finds the slot still set (no duplicate probe) while this thread, seeing
    the breaker open again, keeps looping; or (b) runs after it and finds the slot None, and starts a
    fresh probe. Without that, a probe could decide to exit while a racing failure re-opened the
    breaker and started nothing -- leaving it open forever, since no foreground caller touches the
    socket to record another failure. Sleeping before the probe also means a breaker a live success
    closed during the wait exits without a ping.

    Ownership gates the exit and the slot write together, in that same critical section: a probe
    that was REPLACED while stuck (see _cb_is_open) finds the slot owned by another thread when it
    wakes and leaves at once, touching nothing -- it can neither clear a slot a newer probe has
    claimed (the exit race, re-opened from the other side) nor keep probing beside it."""
    global _cb_probe_thread
    me = threading.current_thread()
    while True:
        with _cb_lock:
            if _cb_probe_thread is not me:
                return  # superseded: the slot belongs to a replacement
            if not _cb_open:
                _cb_probe_thread = None
                return
        _cb_probe_sleep(_CB_COOLDOWN_SECONDS)
        _cb_probe_attempt()


class RateLimiter:
    """
    Unified rate limiter with sliding window algorithm.
    
    Sliding window is more accurate than fixed window:
    - Fixed window: Can get 2x limit at window boundary
    - Sliding window: Smooth, accurate limit enforcement
    """

    _SLIDING_WINDOW_SCRIPT = """
local key = KEYS[1]
local window_start = tonumber(ARGV[1])
local now = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local entry_id = ARGV[5]
local window = tonumber(ARGV[6])

redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)
local current_count = redis.call('ZCARD', key)
if current_count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local reset_at = math.ceil(now + window)
    if oldest[2] then
        reset_at = math.ceil(tonumber(oldest[2]) + window)
    end
    return {0, 0, tostring(reset_at)}
end

redis.call('ZADD', key, now, entry_id)
redis.call('EXPIRE', key, ttl)
local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local reset_at = math.ceil(now + window)
if oldest[2] then
    reset_at = math.ceil(tonumber(oldest[2]) + window)
end
return {1, limit - current_count - 1, tostring(reset_at)}
"""

    # Read-only twin of _SLIDING_WINDOW_SCRIPT: COUNT the entries already inside the window and read
    # the oldest one for the reset, but NEVER ZADD -- asking "am I over?" must not consume budget.
    # ZCOUNT (score >= window_start) needs no prune, so this touches Redis with two pure reads and
    # writes nothing. Returns {over(0/1), reset_at}.
    _SLIDING_WINDOW_PEEK_SCRIPT = """
local key = KEYS[1]
local window_start = tonumber(ARGV[1])
local now = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local window = tonumber(ARGV[4])
local current_count = redis.call('ZCOUNT', key, window_start, '+inf')
local over = 0
local reset_at = math.ceil(now + window)
if current_count >= limit then
    over = 1
    local oldest = redis.call('ZRANGEBYSCORE', key, window_start, '+inf', 'WITHSCORES', 'LIMIT', 0, 1)
    if oldest[2] then
        reset_at = math.ceil(tonumber(oldest[2]) + window)
    end
end
return {over, tostring(reset_at)}
"""

    def __init__(self, redis_client):
        self.redis = redis_client
    
    def _sliding_window_check(
        self,
        key: str,
        limit: int,
        window: int,
        fail_open: bool = True,
        entry_id: Optional[str] = None,
    ) -> Tuple[bool, int, int]:
        """
        Check rate limit using sliding window algorithm.

        Args:
            key: Redis key for rate limiting
            limit: Maximum requests allowed
            window: Time window in seconds
            fail_open: Behaviour when the Redis backend errors. True (default) ->
                allow the request (suits general API traffic, where a Redis blip
                shouldn't take the whole service down). False -> raise
                RateLimiterUnavailable so a security-sensitive caller (auth) can
                deny or fall back to a durable throttle instead of silently
                disabling rate limiting.
            entry_id: The window entry an allowed call adds, so the caller can give the charge back
                (release). A random one by default.

        Returns:
            (allowed, remaining, reset_time)
        """
        now = time.time()
        window_start = now - window

        # Circuit breaker: skip Redis during a known outage so we don't pay the connect
        # timeout per request. Open => behave exactly as a Redis failure would (fail
        # closed -> raise so auth drops to its DB fallback; fail open -> allow).
        if _cb_is_open(now):
            if not fail_open:
                raise RateLimiterUnavailable("rate limiter circuit open (Redis recently unavailable)")
            return True, limit, int(now + window)

        try:
            # Prune, count, decide, and insert as one Redis-side operation. A pipeline
            # alone cannot stop concurrent requests from all observing the same count.
            # Instrumented: this eval is the general-API middleware's per-request Redis touch, so it
            # is the discovery stall every route crosses during an outage; timed_redis names the path
            # (never the key) if it runs long.
            from app.core import redis_guard
            results = redis_guard.timed_redis(
                "RateLimiter._sliding_window_check",
                lambda: self.redis.eval(
                    self._SLIDING_WINDOW_SCRIPT,
                    1,
                    key,
                    window_start,
                    now,
                    limit,
                    window + 1,
                    entry_id or str(uuid.uuid4()),
                    window,
                ))
            _cb_record_success()  # Redis is healthy — reset the breaker
            allowed = bool(int(results[0]))
            remaining = max(0, int(results[1]))
            reset_time = int(results[2])
            return allowed, remaining, reset_time
            
        except Exception as e:
            _cb_record_failure(time.time())  # trip the breaker after repeated failures
            # Only the kind of error: a server that refuses the command quotes it, with the key that names the caller.
            logger.error(f"Rate limit check failed: {type(e).__name__}")
            if not fail_open:
                # Fail closed: signal the caller so it can deny the request or
                # fall back to a durable throttle. Never silently allow
                # security-sensitive traffic when Redis is down.
                raise RateLimiterUnavailable(str(e)) from e
            # Fail open (default): on a Redis error, allow the request so a Redis
            # blip doesn't take down general API traffic.
            return True, limit, int(now + window)
    
    def peek_rate_limit(
        self,
        identifier: str,
        limit: int,
        window: int,
        prefix: str = "rate_limit",
    ) -> Tuple[bool, int]:
        """Read whether `identifier` is AT OR OVER its sliding-window limit right now, WITHOUT
        charging the bucket and WITHOUT touching the breaker's state.

        The pre-flight ("can I?") counterpart to check_rate_limit ("I am -- am I allowed?"): it
        counts the entries already in the window and reads the oldest for the reset, but never adds a
        member, so asking never consumes budget. It also never records breaker success/failure -- a
        health probe must OBSERVE the breaker, not drive it (the charging paths and the background
        probe own that state machine). When the breaker is OPEN it raises RateLimiterUnavailable with
        no socket, the same contract an auth caller relies on, so the caller drops to its durable DB
        peek exactly as the charging path drops to the DB throttle; any Redis error does the same,
        because a pre-flight read must never silently under-report a block by claiming "not limited"
        on error. Returns (over_limit, retry_after_seconds); retry_after is 0 when under the limit.
        """
        now = time.time()
        window_start = now - window
        if _cb_is_open(now):
            raise RateLimiterUnavailable("rate limiter circuit open (Redis recently unavailable)")
        key = f"{prefix}:{identifier}"
        try:
            from app.core import redis_guard
            results = redis_guard.timed_redis(
                "RateLimiter.peek_rate_limit",
                lambda: self.redis.eval(
                    self._SLIDING_WINDOW_PEEK_SCRIPT,
                    1,
                    key,
                    window_start,
                    now,
                    limit,
                    window,
                ))
            over = bool(int(results[0]))
            reset_at = int(results[1])
            # retry_after is meaningful only when over the limit; report 0 otherwise, so a caller
            # never reads a spurious wait out of an under-limit peek (whose reset is just now+window).
            # Clamp to the window: reset_at is math.ceil(oldest + window) in the Lua while the wait
            # here truncates now with int(), so when the oldest entry's fractional second exceeds
            # now's the two roundings disagree and the raw value is window + 1. A retry-after must
            # never exceed the window it belongs to.
            # An over-limit peek is always >= 1, so a 0 here means exactly "not limited".
            return over, (retry_after_seconds(reset_at, window, now) if over else 0)
        except Exception as e:
            # Do NOT trip the breaker here: this observer must not drive the state machine. Signal
            # unavailability so the caller uses the durable DB peek instead of trusting a blank read.
            raise RateLimiterUnavailable(str(e)) from e

    def check_rate_limit(
        self,
        identifier: str,
        limit: int,
        window: int,
        prefix: str = "rate_limit",
        fail_open: bool = True,
        entry_id: Optional[str] = None,
    ) -> Tuple[bool, int, int]:
        """
        Check if rate limit is exceeded for an identifier.

        Args:
            identifier: Unique identifier (IP, user ID, etc.)
            limit: Maximum requests allowed
            window: Time window in seconds
            prefix: Redis key prefix
            fail_open: See _sliding_window_check. Default True. Auth paths pass
                False so a Redis outage raises RateLimiterUnavailable instead of
                silently allowing the request.
            entry_id: See _sliding_window_check: name the charge, to give it back with release().

        Returns:
            (allowed, remaining, reset_time)
        """
        key = f"{prefix}:{identifier}"
        return self._sliding_window_check(key, limit, window, fail_open=fail_open, entry_id=entry_id)

    def release(self, identifier: str, entry_id: str, prefix: str = "rate_limit") -> bool:
        """Give back one charge check_rate_limit made with ``entry_id``: take its entry out of the
        window, so it no longer counts. A sign-in with the right password gives its charges back, so
        the login throttle counts only failures. Best-effort and never raises: a charge that cannot be
        given back stays counted until the window passes it, which is what happened to every charge
        before. Does nothing while the breaker is open, and never drives it. Returns whether an entry
        was removed."""
        if not entry_id or _cb_is_open(time.time()):
            return False
        try:
            from app.core import redis_guard
            return bool(redis_guard.timed_redis(
                "RateLimiter.release", lambda: self.redis.zrem(f"{prefix}:{identifier}", entry_id)))
        except Exception as e:  # noqa: BLE001 - giving a charge back is best-effort
            logger.warning(f"Rate limit release skipped: {type(e).__name__}")
            return False
    
    def wait_after(self, identifier: str, amount: int, limit: int, window: int, prefix: str) -> int:
        """Counts ``amount`` more for ``identifier``, where one request does the work of many, and answers how many
        seconds it waits until it may go on: 0 while it is under ``limit`` in ``window`` seconds, counted from its
        first. With 0 it only asks. Redis cannot be asked: nobody waits, as for any request of a signed-in person."""
        key = f"{prefix}:{identifier}"
        if _cb_is_open(time.time()):
            return 0

        def count():
            so_far = int(self.redis.incrby(key, amount))
            left = int(self.redis.ttl(key))
            if left < 0:                    # the first of a window
                self.redis.expire(key, window)
                left = window
            return max(1, left) if so_far >= limit else 0
        try:
            from app.core import redis_guard
            waits = redis_guard.timed_redis("RateLimiter.wait_after", count)
            _cb_record_success()
            return waits
        except Exception as e:  # noqa: BLE001
            _cb_record_failure(time.time())
            logger.error(f"Rate limit check failed: {type(e).__name__}")
            return 0

    def get_rate_limit_headers(
        self,
        limit: int,
        remaining: int,
        reset_time: int
    ) -> Dict[str, str]:
        """
        Generate standard rate limit headers.
        
        Headers:
            X-RateLimit-Limit: Maximum requests allowed
            X-RateLimit-Remaining: Requests remaining in current window
            X-RateLimit-Reset: Unix timestamp when the limit resets
        """
        return {
            "X-RateLimit-Limit": str(limit),
            "X-RateLimit-Remaining": str(remaining),
            "X-RateLimit-Reset": str(reset_time)
        }
    
    def check_and_raise(
        self,
        identifier: str,
        limit: int,
        window: int,
        prefix: str = "rate_limit",
        message: str = "Rate limit exceeded"
    ):
        """
        Check rate limit and raise HTTPException if exceeded.
        
        This is a convenience method for use in endpoints.
        """
        allowed, remaining, reset_time = self.check_rate_limit(
            identifier, limit, window, prefix
        )
        
        if not allowed:
            # Clamp to the window (see peek_rate_limit): the Lua ceils reset while this truncates
            # now, so the raw gap can be window + 1; a retry-after must never exceed its window.
            retry_after = retry_after_seconds(reset_time, window)
            raise RateLimitExceeded(
                message=message,
                retry_after=retry_after,
                limit=limit,
                remaining=0
            )
        
        return remaining, reset_time


def _refusal(category: str, identifier: str, seconds: int) -> str:
    """What a request over its class's limit is told. For a sign-in, whose limit all people behind one address share, it
    says so, and how long to wait: nobody there did anything wrong."""
    if category != "auth":
        return "Rate limit exceeded. Please try again later."
    wait = "1 second" if seconds == 1 else f"{seconds} seconds"
    if identifier.startswith("ip:"):
        return f"Many sign-ins are coming from your network at the moment. Try again in {wait}."
    return f"Many requests are coming from your account at the moment. Try again in {wait}."


class RateLimitMiddleware(TrueEndMiddleware):
    """
    FastAPI middleware for automatic rate limiting.
    
    Applies rate limiting to all API endpoints with customizable limits.
    Adds rate limit headers to all responses.
    """
    
    def __init__(
        self,
        app,
        rate_limiter: RateLimiter,
        default_limit: int = 100,
        default_window: int = 60,
        auth_limit: Optional[int] = None,
        auth_window: Optional[int] = None,
        upload_limit: Optional[int] = None,
        upload_window: Optional[int] = None,
        upload_chunk_limit: Optional[int] = None,
        upload_chunk_window: Optional[int] = None,
        download_limit: Optional[int] = None,
        download_window: Optional[int] = None,
        poll_limit: Optional[int] = None,
        poll_window: Optional[int] = None,
        call_limit: Optional[int] = None,
        call_window: Optional[int] = None,
        policy_provider: Optional[Callable[[], Mapping[str, RateLimitRule]]] = None,
        exclude_paths: Optional[list] = None,
    ):
        super().__init__(app)
        self.rate_limiter = rate_limiter
        self.default_limit = default_limit
        self.default_window = default_window
        self.policy_provider = policy_provider
        self._static_policy = MappingProxyType({
            "default": RateLimitRule(default_limit, default_window),
            "auth": RateLimitRule(
                auth_limit if auth_limit is not None else default_limit,
                auth_window if auth_window is not None else default_window,
            ),
            "upload": RateLimitRule(
                upload_limit if upload_limit is not None else default_limit,
                upload_window if upload_window is not None else default_window,
            ),
            "upload_chunk": RateLimitRule(
                upload_chunk_limit if upload_chunk_limit is not None else default_limit,
                upload_chunk_window if upload_chunk_window is not None else default_window,
            ),
            "download": RateLimitRule(
                download_limit if download_limit is not None else default_limit,
                download_window if download_window is not None else default_window,
            ),
            "poll": RateLimitRule(
                poll_limit if poll_limit is not None else default_limit,
                poll_window if poll_window is not None else default_window,
            ),
            "call": RateLimitRule(
                call_limit if call_limit is not None else default_limit,
                call_window if call_window is not None else default_window,
            ),
        })
        self.exclude_paths = exclude_paths or list(RATE_LIMIT_EXCLUDE_PATHS)
    
    def _get_client_identifier(self, request: Request, sign_out: bool = False) -> str:
        """
        Extract client identifier from request.

        Priority:
        1. User ID from request.state (if some earlier layer set it)
        2. User ID decoded from the bearer token (best-effort, no DB hit)
        3. IP address

        Preferring the authenticated user means one user's traffic doesn't consume another's
        budget just because they share a NAT / proxy egress IP; anonymous traffic (login, static)
        still buckets by trusted-proxy-aware IP. The token decode is best-effort — a missing or
        invalid token silently falls through to the IP bucket (the request will be rejected by the
        real auth dependency downstream anyway).

        `sign_out` (the web app's sign-out, is_sign_out_request): counted by the session its token
        names, never by the account (sign_out_session_of: the token read as that route reads it,
        expired or not, its signature checked all the same), so the sign-out of a session that has run
        out is counted as the sign-out of a live one is, and no other token of the account, expired,
        signed out or a temporary credential's, can use up that session's sign-out. A token that names
        no session is counted by address.
        """
        # The session's token: an Authorization header's, or the web app's session cookie's when the request names
        # that session. The cookie alone, which the browser also sends for a page of another port or of a
        # neighbouring name, is counted by address: it must not use up the account's budget.
        from app.core.session_cookie import bearer_of, named_cookie_token
        bearer = bearer_of(request.headers) or named_cookie_token(request)

        if sign_out:
            if bearer:
                try:
                    session = sign_out_session_of(bearer)
                    if session:
                        return session
                except Exception:
                    pass  # by address
        else:
            # 1. Explicit request.state (kept for forward-compat with an auth middleware).
            if hasattr(request.state, "user_id") and request.state.user_id:
                return f"user:{request.state.user_id}"

            # 2. Best-effort identity from the bearer token (HS256 decode is cheap; no DB lookup).
            if bearer is not None:
                try:
                    from app.core.security import verify_access_token
                    payload = verify_access_token(bearer)
                    sub = payload.get("sub") if payload else None
                    if sub:
                        return f"user:{sub}"
                except Exception:
                    pass  # fall through to IP

        # 3. Fall back to IP — trusted-proxy aware (a direct client can't spoof X-Forwarded-For), kept
        # under the address's throttle subject (an IPv6 address grouped to its /64).
        from app.core.net_utils import client_ip
        from app.core.addresses import throttle_subject
        return f"ip:{throttle_subject(client_ip(request))}"
    
    def _should_rate_limit(self, method: str, path: str) -> bool:
        """Check if a request should be rate limited."""
        if method not in ("GET", "HEAD"):
            return True
        if is_page(method, path):
            return False
        # Exclude health checks and documentation
        for excluded in self.exclude_paths:
            if path.startswith(excluded):
                return False
        return True
    
    async def dispatch(self, request: Request, call_next):
        """Process request with rate limiting."""
        path = request.url.path
        
        # Skip rate limiting for excluded paths
        if not self._should_rate_limit(request.method, path):
            return await call_next(request)
        # A provider's logout is counted by its own route, for each provider and source (see above).
        if is_provider_logout_request(request.method, path):
            return await call_next(request)
        # So is a sign-in the browser makes by itself.
        if is_quiet_sign_in_request(request.method, path):
            return await call_next(request)
        
        # Resolve one deterministic class, then who is counted, then one rule. The provider is a bounded
        # cache; no request performs an unconditional PostgreSQL query.
        category = classify_api_rate_limit(request.method, path)
        # The web app's sign-out: the auth class's rule, in a bucket of its own (SIGN_OUT_BUCKET), by the session
        # its token names (_get_client_identifier).
        sign_out = category == "auth" and is_sign_out_request(request.method, path)
        identifier = self._get_client_identifier(request, sign_out=sign_out)
        # The larger budgets of a call and of photos are an account's: a request no valid token names (counted by
        # address) is counted in the default class, so it never gets more than any other request without one.
        if category in ("call", "photo") and not identifier.startswith("user:"):
            category = "default"
        # What the page asks before anybody signed in (OPENING_PATHS).
        elif identifier.startswith("ip:") and is_opening(request.method, path):
            category = "poll"
        policy = self._static_policy
        if self.policy_provider is not None:
            try:
                candidate = self.policy_provider()
                if category in candidate:
                    policy = candidate
            except Exception:  # noqa: BLE001 - retain deployment defaults on provider failure
                logger.warning("Could not resolve the live API rate-limit policy; using deployment defaults")
        rule = PHOTO_RULE if category == "photo" else policy.get(category, self._static_policy["default"])
        bucket = SIGN_OUT_BUCKET if sign_out else category

        # Class prefixes isolate budgets: traffic in one class cannot consume another.
        allowed, remaining, reset_time = self.rate_limiter.check_rate_limit(
            identifier,
            rule.limit,
            rule.window,
            prefix=f"rate_limit:api:{bucket}",
        )
        headers = self.rate_limiter.get_rate_limit_headers(
            rule.limit,
            remaining,
            reset_time,
        )

        if not allowed:
            retry_after = retry_after_seconds(reset_time, rule.window)
            headers["Retry-After"] = str(retry_after)
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "detail": _refusal(category, identifier, retry_after),
                    "retry_after": retry_after,
                },
                headers=headers,
            )

        response = await call_next(request)
        for header_name, header_value in headers.items():
            response.headers[header_name] = header_value
        
        return response


def rate_limit(
    limit: int,
    window: int = 60,
    per: str = "ip",
    key_prefix: str = "rate_limit:custom"
):
    """
    Decorator for endpoint-specific rate limiting.
    
    Usage:
        @app.get("/api/expensive-operation")
        @rate_limit(limit=10, window=60, per="user")
        async def expensive_operation():
            ...
    
    Args:
        limit: Maximum requests allowed
        window: Time window in seconds
        per: Rate limit per "ip" or "user"
        key_prefix: Redis key prefix
    """
    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            # Find the Request object in kwargs
            request = kwargs.get("request") or next(
                (arg for arg in args if isinstance(arg, Request)), None
            )
            
            if not request:
                logger.warning(f"No request object found for rate limiting in {func.__name__}")
                return await func(*args, **kwargs)
            
            # Get identifier based on 'per' parameter (trusted-proxy-aware client IP).
            from app.core.net_utils import client_ip as _client_ip
            from app.core.addresses import throttle_subject
            if per == "user" and hasattr(request.state, "user_id") and request.state.user_id:
                identifier = f"user:{request.state.user_id}"
            else:
                identifier = f"ip:{throttle_subject(_client_ip(request))}"
            
            # Initialize rate limiter
            rate_limiter = RateLimiter(redis_client)
            
            # Check rate limit
            allowed, remaining, reset_time = rate_limiter.check_rate_limit(
                identifier,
                limit,
                window,
                prefix=key_prefix
            )
            
            if not allowed:
                retry_after = retry_after_seconds(reset_time, window)
                headers = rate_limiter.get_rate_limit_headers(limit, 0, reset_time)
                headers["Retry-After"] = str(retry_after)
                
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Rate limit exceeded for {func.__name__}. Try again in {retry_after} seconds.",
                    headers=headers
                )
            
            # Call the original function
            return await func(*args, **kwargs)
        
        return wrapper
    return decorator


# Global rate limiter instance
rate_limiter = RateLimiter(redis_client)
