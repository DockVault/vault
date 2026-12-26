"""Import-safe database and cache consumer initialization."""

from contextlib import contextmanager
import ssl
import threading

import redis
from redis.backoff import NoBackoff
from redis.retry import Retry
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import QueuePool

from app.core import database_away  # noqa: F401  # its pool listener: the line when the database answers again
from app.core import request_end
from app.core.config import (
    RuntimeBootstrapError,
    RuntimeNotReady,
    initialize_runtime,
    runtime_is_initialized,
    settings,
)
from app.core.models import Base

_consumer_lock = threading.Lock()
# Server-side lock_timeout (ms) applied to every app connection via libpq options, so any statement
# that waits on a row lock longer than this fails with a clean error instead of blocking a request
# path forever. A backstop, not the mechanism: the app avoids holding contended locks in request
# paths. The boot-time DDL/migration transaction overrides this to 0 (SET LOCAL) because schema
# changes may legitimately wait on a lock; and the Postgres service also sets
# idle_in_transaction_session_timeout in the deploy composes as a second backstop. No env flag.
_LOCK_TIMEOUT_MS = 5000
# Every app connection's session runs in UTC. The timestamp columns hold UTC with no zone attached,
# and a zone-aware value bound into one (a write, or a comparison) is converted through the session's
# time zone, which is otherwise the database's: on a database set to another zone such values were off
# by its offset. Pinned here, they are UTC whatever the database is set to.
_CONNECT_OPTIONS = f"-c lock_timeout={_LOCK_TIMEOUT_MS} -c timezone=UTC"
# The pool keeps POOL_SIZE connections open and opens more when needed, up to pool_capacity().
POOL_SIZE = 10
# The web server's pool (pool_capacity) holds one connection for each piece of work that is bounded and holds a
# connection while it runs: every transfer the two ceilings admit (a download, an upload's completion, a copy or a
# move, each holding its request's connection; a transfer waiting for its slot holds none) and every sign-in
# handed to app/core/auth_offload.py. When those could take every connection (a burst of copies before copies were
# admitted; downloads waiting for a slot holding their read transaction), the next request's first query waited
# for one ON the event loop, which answers every request, for up to the pool's 30 s timeout (on the loop it now
# waits for none: LoopSafeQueuePool, below).
#
# LOOP_RESERVE connections more are left for everything else together, which this does not count and nothing
# bounds below the pool:
# - the requests the event loop answers, each holding one while it queries;
# - the synchronous routes, which the framework runs in its own thread pool, up to 40 at once, each holding
#   its session's connection while it runs (the activity search and export, the compliance cases' reads, file
#   contents and exports);
# - the mail sent without the request waiting for it (a password reset, an email action), one thread per mail,
#   holding a session while the mail is sent; nothing bounds how many;
# - the background threads that use the database: maintenance, the owner notices, the recording levels and the
#   managed settings refreshers, and the last-opened writer (app/core/vault_access.py);
# - the password checks handed to a thread (app/core/hash_slots.py, HAND_OFFS_AT_MOST: 8 at once), each holding its
#   request's connection while it waits for its turn, and at most 2 more that hold one while they wait in line for a
#   place among those (HOLDING_IN_LINE_AT_MOST): together the ten, never more;
# - the parts of long lists (app/core/long_lists.py), one at a time, and at most two such lists that are counted, each
#   on a connection of its own; the request holds none meanwhile, and those that wait for their turn hold none;
# - the deletion of an upload link's emptied vault after a file or a folder is deleted in it, which runs in
#   app/core/off_loop.py's pool without a transfer slot, at most once a link.
# So the ten are kept only while those need no more than ten at once. When they need more, the next query waits
# for one in a thread, and is answered busy at once on the loop (LoopSafeQueuePool): a burst of those is not
# prevented here.
LOOP_RESERVE = 10
# The least the pool holds, as it always held: 10 kept open and 20 more. A process that carries no transfers (the
# SFTP server, a command run in the container) keeps this: SFTP transfers are not on the ceiling.
MIN_CAPACITY = 30


# PostgreSQL's client library keeps the room for the longest statement a connection sent and the longest row it read for
# as long as the connection is open, and the pool keeps ten open. Long notes, saved and read a few dozen times, left
# the web server 50 to 75 MiB larger for good: in a small container the memory of a password check. Ten pictures for
# mails, of up to 5 MiB each, left 200. So a connection that carried a value longer than this is not kept
# (LoopSafeQueuePool). What a statement sends is looked at for every statement (_note_a_long_value_sent). What a row
# brings is not, since each of its values would have to be: the few places that read a value that can be so long say so
# (carries). They are the notes and the links to them (app/core/models.py, app/core/note_migrations.py), the pictures
# for mails (app/core/email_actions.py, load_resource) and the archived parts of the audit log
# (app/core/audit_archive.py, read_payload).
LONG_VALUE = 256 * 1024
_CARRIED_A_LONG_VALUE = "carried a long value"


def carries(session, value) -> None:
    """``value`` came from the database over the connection ``session`` uses now."""
    if session is not None and len(value) > LONG_VALUE:
        session.connection().info[_CARRIED_A_LONG_VALUE] = True


@event.listens_for(Engine, "before_cursor_execute")
def _note_a_long_value_sent(conn, cursor, statement, parameters, context, executemany):
    """0.2 microseconds for a statement with one value, 2 for one with sixteen. Told by the shape, not by
    ``executemany``: rows that SQLAlchemy puts into one statement come as one tuple or dict, and it is true then too."""
    for one in parameters if isinstance(parameters, list) else (parameters,):
        for value in one.values() if isinstance(one, dict) else one or ():
            sent = getattr(value, "adapted", value)             # the driver wraps bytes (psycopg2.Binary)
            if isinstance(sent, (str, bytes, bytearray, memoryview)) and len(sent) > LONG_VALUE:
                conn.info[_CARRIED_A_LONG_VALUE] = True
                return


def _on_event_loop() -> bool:
    """On the event loop of the web server once it serves (app/core/hash_slots.py, serving): any other loop, and
    every thread, waits for a connection as before."""
    from app.core import hash_slots
    return hash_slots.on_the_servers_loop()


class LoopSafeQueuePool(QueuePool):
    """The pool of the engines this module makes: a checkout asked on the event loop never waits for a connection.

    A connection is given back when the request holding it ends, and that request ends on the event loop. A
    checkout that waited on the loop for one (up to the pool's 30 s) therefore waited for something only the loop
    could bring: with every connection held by requests the loop was to finish, the loop stopped for 30 s at each
    such checkout, the requests holding the connections could not end, and the next request's checkout stopped it
    again. Measured with 30 people signing in at once and loading their pages, every connection sat idle in a
    transaction and the vault answered nothing until PostgreSQL ended the sessions ten minutes later.

    So on the loop, when no connection is free and the pool may open no more, the checkout fails at once
    (sqlalchemy.exc.TimeoutError, which the web server answers as busy: 503 with Retry-After); a thread waits as
    before, at most the pool's timeout."""

    def _do_return_conn(self, record):
        """One that carried a long value is closed, and opened anew when it is asked for (see LONG_VALUE)."""
        if record.info.get(_CARRIED_A_LONG_VALUE):
            record.close()
        super()._do_return_conn(record)

    @property
    def _timeout(self):
        return 0 if _on_event_loop() else self._thread_timeout

    @_timeout.setter
    def _timeout(self, value):
        self._thread_timeout = value

    def left(self) -> int:
        """How many more connections may be taken from it."""
        return self.size() + self._max_overflow - self.checkedout()

    def recreate(self):
        pool = super().recreate()
        pool._timeout = self._thread_timeout
        return pool


def pool_capacity(max_concurrent_transfers) -> int:
    """The most connections the web server's pool opens, with the transfer ceiling configured as
    ``max_concurrent_transfers``: one for each transfer and sign-in that can run at once, and LOOP_RESERVE more for
    everything else (see the comment above: not a reserve for the event loop alone). 38 at the default ceiling of
    16; with the SFTP server's 30 that is 68, and 98 at a ceiling of 40 (connection_room says what the database
    lets the vault's role open)."""
    from app.core.auth_offload import AUTH_OFFLOAD_LIMIT
    from app.core.transfer_admission import admitted_at_most
    return max(MIN_CAPACITY, admitted_at_most(max_concurrent_transfers) + AUTH_OFFLOAD_LIMIT + LOOP_RESERVE)


# PostgreSQL accepts max_connections (100 unless it is told otherwise), and keeps superuser_reserved_connections of
# them (3 by default) for superusers: a role that is not one opens at most the rest, 97 by default (the role the
# shipped composes create is a superuser; one on a database of your own may not be), and fewer when the role has a
# connection limit of its own. Past what the role may open, the next connection is refused: a request fails, or the
# SFTP server cannot read a session. The web server's pool and the SFTP server's (pool_capacity and MIN_CAPACITY)
# fit in 97 up to a ceiling of 39 and in 100 up to 42; the management tool's commands run in the container open one
# or two more while they run.
_ROOM_SQL = ("SELECT current_setting('max_connections')::int, current_setting('superuser_reserved_connections')::int, "
             "r.rolsuper, r.rolconnlimit FROM pg_roles r WHERE r.rolname = current_user")


def connection_room(row, max_concurrent_transfers, runs_sftp: bool) -> dict:
    """What the pools may open at the transfer ceiling ``max_concurrent_transfers`` (the web server's, and the SFTP
    server's when ``runs_sftp``) against what the database lets the vault's role open, from ``row`` (_ROOM_SQL's
    answer: max_connections, superuser_reserved_connections, whether the role is a superuser, its own limit, -1 for
    none). ``highest_ceiling`` is the highest ceiling whose pools fit, 0 when none does."""
    max_connections, reserved, superuser, role_limit = (int(row[0]), int(row[1]), bool(row[2]), int(row[3]))
    usable = max_connections - (0 if superuser else reserved)
    if role_limit >= 0:
        usable = min(usable, role_limit)
    others = MIN_CAPACITY if runs_sftp else 0
    highest = 0
    for ceiling in range(1, 1001):
        if pool_capacity(ceiling) + others > usable:
            break
        highest = ceiling
    return {"needed": pool_capacity(max_concurrent_transfers) + others, "usable": usable,
            "max_connections": max_connections, "reserved": 0 if superuser else reserved, "superuser": superuser,
            "role_limit": role_limit, "highest_ceiling": highest}


def report_connection_room() -> None:
    """At the web server's start: say when the pools may open more connections than the database lets the vault's
    role open (connection_room), and what to change. Never raises: a database that cannot be asked is said, and the
    start goes on."""
    from sqlalchemy import text
    try:
        engine = _require_engine()
        if engine.dialect.name != "postgresql":
            return
        from app.core.sftp_versions import deployment_runs_sftp
        with engine.connect() as connection:
            row = connection.execute(text(_ROOM_SQL)).first()
        if row is None:
            return
        room = connection_room(row, settings.max_concurrent_transfers, deployment_runs_sftp())
    except Exception as exc:  # noqa: BLE001
        print(f"Warning: the database's connection limit was not checked ({type(exc).__name__})")
        return
    if room["needed"] <= room["usable"]:
        return
    kept = (f", {room['reserved']} of them kept for superusers" if room["reserved"] else "")
    print(f"Warning: at MAX_CONCURRENT_TRANSFERS={settings.max_concurrent_transfers} the database pools of the web "
          f"server and the SFTP server may open {room['needed']} connections, more than the database lets this "
          f"role open ({room['usable']}: max_connections {room['max_connections']}{kept}). When they are all in "
          f"use, the next request fails. Set MAX_CONCURRENT_TRANSFERS to {room['highest_ceiling']} or less, or raise "
          f"the database's max_connections.", flush=True)


_engine = None
_session_factory = None
_redis_client = None


def database_tls_args() -> dict:
    """The libpq parameters the database connection adds with INTERNAL_TLS on: TLS with the server's certificate
    checked against INTERNAL_TLS_CA_FILE and its name against the host in DATABASE_URL (verify-full), and nothing
    older than TLS 1.2 (the bundled database speaks 1.3 only; a database of the operator's own may speak 1.2). They are
    given as connect arguments, which win over the same parameters in DATABASE_URL, so a URL that says less is not
    obeyed. Empty with it off: the URL says, as before (docs/design/database-and-cache-encryption.md)."""
    if not settings.internal_tls:
        return {}
    return {"sslmode": "verify-full", "sslrootcert": settings.internal_tls_ca_file,
            "ssl_min_protocol_version": "TLSv1.2"}


def cache_tls_args() -> dict:
    """The options every Redis client of the vault adds with INTERNAL_TLS on: TLS, nothing older than TLS 1.2, the
    server's certificate checked against INTERNAL_TLS_CA_FILE, and its name against REDIS_HOST. Empty with it off."""
    if not settings.internal_tls:
        return {}
    return {"ssl": True, "ssl_ca_certs": settings.internal_tls_ca_file, "ssl_cert_reqs": "required",
            "ssl_check_hostname": True, "ssl_min_version": ssl.TLSVersion.TLSv1_2}


def _require_internal_tls_authority() -> None:
    """With INTERNAL_TLS on, the authority file must be there and readable before a client is made: without it every
    connection would fail later with a message about a handshake, so the start says what is missing now. A start that
    cannot read it is refused (RuntimeBootstrapError), never let through without verification."""
    if not settings.internal_tls:
        return
    path = settings.internal_tls_ca_file
    try:
        with open(path, "rb") as handle:
            readable = b"BEGIN CERTIFICATE" in handle.read()
    except OSError:
        readable = False
    if not readable:
        raise RuntimeBootstrapError(
            "internal-tls-authority-missing",
            "INTERNAL_TLS is on, and INTERNAL_TLS_CA_FILE (%s) holds no certificate this process can read: the "
            "database and the cache cannot be verified. Run python3 dockvault.py tls status on the host." % path,
        )


def _cache_settings() -> dict:
    """How the server's Redis clients connect (redis_client, live_feed_redis)."""
    return dict(
        host=settings.redis_host,
        port=settings.redis_port,
        db=settings.redis_db,
        password=settings.redis_password if settings.redis_password else None,
        decode_responses=True,
        socket_connect_timeout=settings.redis_connect_timeout,
        socket_timeout=settings.redis_socket_timeout,
        socket_keepalive=True,
        health_check_interval=30,
        retry=Retry(NoBackoff(), 0),
        **cache_tls_args(),
    )


def initialize_consumers(*, carries_transfers=False) -> None:
    """Construct process-local SQLAlchemy and Redis clients exactly once.

    Client construction does not open a network connection; schema creation and health
    checks remain explicit operations. Locals are assigned only after every constructor
    succeeds, so a partial failure cannot publish a half-initialized consumer set.

    ``carries_transfers``: the process carries the web transfers the ceiling admits (the web server), so its
    pool is sized from the ceiling (pool_capacity); any other process (the SFTP server, a command) keeps
    MIN_CAPACITY. Sized from the ceiling too, the SFTP server's pool and the web server's together passed
    PostgreSQL's 100 connections from a ceiling of about 25.
    """
    global _engine, _session_factory, _redis_client
    with _consumer_lock:
        if _engine is not None:
            return
        if not runtime_is_initialized():
            initialize_runtime(interactive=False)
        if not (settings.database_url or "").strip():
            raise RuntimeBootstrapError(
                "required-secret-missing",
                "The database credential is unavailable.",
            )
        _require_internal_tls_authority()
        try:
            engine = create_engine(
                settings.database_url,
                poolclass=LoopSafeQueuePool,
                pool_pre_ping=True,
                pool_size=POOL_SIZE,
                max_overflow=(pool_capacity(settings.max_concurrent_transfers) if carries_transfers
                              else MIN_CAPACITY) - POOL_SIZE,
                echo=settings.log_level == "DEBUG",
                # A database error's text, and the DEBUG echo, leave out the statement's bound values:
                # they are names typed at sign-in, addresses, file names, and an error is printed to
                # the container log. Nothing reads the values back out of an error.
                hide_parameters=True,
                connect_args={"connect_timeout": 5, "options": _CONNECT_OPTIONS, **database_tls_args()},
            )
            factory = sessionmaker(
                autocommit=False,
                autoflush=False,
                bind=engine,
            )
            cache = redis.Redis(**_cache_settings())
        except Exception:
            try:
                engine.dispose()
            except Exception:
                pass
            raise RuntimeBootstrapError(
                "consumer-initialization-failed",
                "Database or cache consumers could not be initialized.",
            ) from None
        # A committed audit row signals the Activity page (see app/core/audit_signal.py).
        from app.core import audit_signal
        audit_signal.install(factory)
        _engine = engine
        _session_factory = factory
        _redis_client = cache


def _require_engine():
    initialize_consumers()
    return _engine


def _require_session_factory():
    initialize_consumers()
    return _session_factory


def _require_redis_client():
    initialize_consumers()
    return _redis_client


class _RedisClientProxy:
    """Stable import target that resolves the explicitly initialized cache client."""

    def __getattr__(self, name):
        return getattr(_require_redis_client(), name)

    def __repr__(self):
        return "<DockVault Redis client>"


redis_client = _RedisClientProxy()

# The connections the live sockets' subscription may hold in one process: one, whatever the number of sockets.
LIVE_FEED_MAX_CONNECTIONS = 1


def live_feed_redis():
    """A Redis client for the one subscription the live sockets of this process share (app/core/live_feed.py):
    asyncio, so it is read on the event loop without a thread; the same server, credentials and timeouts as
    redis_client; and a pool of its own of LIVE_FEED_MAX_CONNECTIONS, so the subscription is never a connection the
    rest of the server is handed for its commands, and never more than one. A new client for each subscription (the
    feed closes it when the subscription ends or fails). No retry inside the client: the feed tries again itself,
    with a pause that grows. No health check inside the client either: the feed asks for a pong itself after a
    silence, and closes a subscription that gives none (a client's own check sends its ping but reads no answer)."""
    _require_redis_client()
    import redis.asyncio as redis_asyncio
    from redis.asyncio.retry import Retry as AsyncRetry
    options = _cache_settings()
    options.update(retry=AsyncRetry(NoBackoff(), 0), health_check_interval=0,
                   max_connections=LIVE_FEED_MAX_CONNECTIONS)
    return redis_asyncio.Redis(**options)


def SessionLocal():
    """Return a database session from the initialized process-local factory."""
    return _require_session_factory()()


def started_session():
    """A database session, once this process has initialized its runtime; RuntimeNotReady before.

    SessionLocal() initializes the runtime when nothing has yet, and that installs a newly read value of
    every setting over the shared settings object. Doing that is the process's own start's job, in its
    main thread (bootstrap_entrypoint, the web lifespan). Done from a background thread, it would
    overwrite, at a moment nobody chose, whatever the process has set since. So a background thread's
    turn (the managed-settings refresh, the SFTP version record) asks here, and a turn that is refused
    is skipped: the next one asks again.
    """
    if not runtime_is_initialized():
        raise RuntimeNotReady("this process has not initialized its runtime yet")
    return SessionLocal()


def init_db():
    """Create the database schema against the initialized engine."""
    Base.metadata.create_all(bind=_require_engine())


def get_db() -> Session:
    """FastAPI dependency yielding one database session, noted as the request's own (app/core/request_end.py)."""
    db = SessionLocal()
    request_end.of_the_request(db)
    try:
        yield db
    finally:
        db.close()


@contextmanager
def get_db_context():
    """Transactional database-session context manager."""
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def check_db_connection() -> bool:
    """Check database availability without leaking connection details."""
    try:
        from sqlalchemy import text
        with _require_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        print("Database connection failed")
        return False


_redis_probe_client = None


def redis_probe_ping(timeout: float) -> None:
    """Ping Redis on a dedicated, short-timeout connection for the rate-limiter breaker's health
    probe. Raises on any failure.

    The breaker's probe runs off the request path in a background thread and must not linger, so it
    uses its own connection with a short connect/socket timeout rather than the main client's (whose
    socket timeout is deliberately longer for real work). Built once from the same settings as the
    main client; no health-check interval, since each call is a single one-shot ping."""
    global _redis_probe_client
    initialize_consumers()
    if _redis_probe_client is None:
        _redis_probe_client = redis.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            db=settings.redis_db,
            password=settings.redis_password if settings.redis_password else None,
            decode_responses=True,
            socket_connect_timeout=timeout,
            socket_timeout=timeout,
            socket_keepalive=True,
            retry=Retry(NoBackoff(), 0),
            **cache_tls_args(),
        )
    _redis_probe_client.ping()


def redis_probe_client():
    """The client redis_probe_ping pings on, None until its first call: for a reading that goes with that ping and must
    not linger either (/health's reading of the detection heartbeats, app/core/tripwire_heartbeat.py)."""
    return _redis_probe_client
