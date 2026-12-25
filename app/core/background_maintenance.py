"""Database maintenance the application does not need in order to be correct, done in the background
once the app is serving: building an index, dropping one, changing a table's storage settings.

Done at start, in the list of schema statements, such a change on a large table holds a lock that stops
every write to it until it ends: on the audit log that meant the web app did not answer, audit writes
waited and failed after five seconds (an SFTP sign-in, which writes one, was refused), and a failure left
/health calling the schema incomplete. Done here, it runs on a thread of its own after startup, writes
carry on meanwhile, and until it is done whatever it speeds up works without it, slower.

Every start runs each step in STEPS, in order, and these rules make that safe to repeat:

- Each step has a connection of its own, in autocommit (CREATE and DROP INDEX CONCURRENTLY refuse to run
  inside a transaction), discarded afterwards rather than handed back to the pool.
- Nothing waits without a lock timeout. The connection sets lock_timeout (LOCK_TIMEOUT_MS) before its
  first statement, so a step that cannot get its lock, or that waits too long for older transactions to
  finish, fails instead of waiting for ever. The next attempt picks it up.
- Each step looks first and is idempotent: a valid index is left alone, a drop of an absent index does
  nothing, a statement whose effect is already in place is not run again.
- An interrupted build (a stopped container, a full disk, a lock timeout) leaves an INVALID index behind,
  which Postgres keeps updating on every write and never reads. A build that fails drops it at once where that
  can be done, and so does the next try, which then builds again.
- A build must wait for every transaction that is older than it. Beside one that has been open for long already (a
  backup), it is not begun: it would give up waiting, and leave the index for every write to update until the backup
  ends. It is tried again later.
- One step runs at a time in the whole database, by one session advisory lock: two that build at the same time, in two
  processes, each wait for the other's transaction, and Postgres ends one of them. An invalid index may also be another
  process's build in progress, and dropping that would be wrong; the process holding the lock is the only one at work,
  so an invalid index it finds is a leftover. A process that cannot take the lock looks again later, and mostly finds
  the step done.
- A step that is not done is tried again RETRY_SECONDS later, then after twice that and so on, at most
  RETRY_AT_MOST_SECONDS apart, for as long as the process runs. A failure is logged by its type alone (a driver's
  message can carry values). Nothing here is a schema step: the schema is complete without it, and /health never calls
  it incomplete over a step.

Steps are made with create_index(), drop_index() and statement() and added to STEPS. rebuild_index() is for a caller
that must have one of these indexes made anew, by the same rules (app/core/address_removal.py).
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, replace
from typing import Optional

from sqlalchemy import text

# Stable and arbitrary, distinct from the other advisory lock classes (auth_service uses 0x7443).
_LOCK_CLASS = 0x6978

# How long any statement here waits for a lock, including a concurrent build's wait for older
# transactions, before it gives up; the step is tried again later.
LOCK_TIMEOUT_MS = 30000
# A step that is not done is tried again after this long, and then after twice as long as before each time, up to the
# most: a backup may take hours, and a disk may be full for days.
RETRY_SECONDS = 300.0
RETRY_AT_MOST_SECONDS = 3600.0

CREATE_INDEX = "create_index"
DROP_INDEX = "drop_index"
REBUILD_INDEX = "rebuild_index"
STATEMENT = "statement"


@dataclass(frozen=True)
class Step:
    name: str
    kind: str
    sql: str = ""
    done_sql: str = ""


def create_index(name: str, create_sql: str) -> Step:
    """A step that builds the index ``name`` with ``create_sql``, which must be
    ``CREATE [UNIQUE] INDEX CONCURRENTLY IF NOT EXISTS <name> ...``."""
    if not (create_sql.startswith(f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {name} ")
            or create_sql.startswith(f"CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS {name} ")):
        raise ValueError(f"{name}: the statement must be CREATE [UNIQUE] INDEX CONCURRENTLY IF NOT EXISTS {name}")
    return Step(name, CREATE_INDEX, create_sql)


def rebuild_index(step: Step) -> Step:
    """The step that drops the index ``step`` builds, a valid one too, and builds it again. Stopped between the two, it
    leaves no index or an invalid one, which ``step`` itself makes good at the next start."""
    if step.kind != CREATE_INDEX:
        raise ValueError(f"{step.name}: only an index that a step builds can be built again")
    return replace(step, kind=REBUILD_INDEX)


def drop_index(name: str) -> Step:
    """A step that drops the index ``name``, concurrently, when it exists."""
    return Step(name, DROP_INDEX, f"DROP INDEX CONCURRENTLY IF EXISTS {name}")


def statement(name: str, sql: str, done_sql: str) -> Step:
    """A step that runs ``sql`` unless ``done_sql``, a query answering one boolean, says its effect is
    already in place; and that is a failure unless ``done_sql`` says so afterwards."""
    if not done_sql:
        raise ValueError(f"{name}: a statement step needs the query that says it is done")
    return Step(name, STATEMENT, sql, done_sql)


# The steps every start runs, in order.
STEPS: list[Step] = [
    # The audit log's timestamp was indexed twice (idx_audit_timestamp and ix_audit_logs_timestamp, identical):
    # every audit write paid for both.
    drop_index("ix_audit_logs_timestamp"),
    # Vacuum and analyze the audit log after 2 % of its rows changed rather than 20 %: the pruner deletes
    # from it in batches, and on a large log the default would leave the dead rows and the planner's
    # statistics behind for a long time. ALTER TABLE ... SET takes a lock that audit writes pass through.
    statement("audit_logs_autovacuum",
              "ALTER TABLE audit_logs SET (autovacuum_vacuum_scale_factor = 0.02, "
              "autovacuum_analyze_scale_factor = 0.02)",
              "SELECT coalesce(c.reloptions @> ARRAY['autovacuum_vacuum_scale_factor=0.02', "
              "'autovacuum_analyze_scale_factor=0.02']::text[], false) FROM pg_class c "
              "JOIN pg_namespace n ON n.oid = c.relnamespace "
              "WHERE c.relname = 'audit_logs' AND n.nspname = current_schema()"),
    # The audit archive's blocks are compressed already: stored without Postgres's own compression, each is kept
    # as it is, and its length is read from its pointer without reading it (the daily check of the blocks'
    # lengths reads no payload). On an empty table, as when it is first created, this is instant.
    statement("audit_archive_blocks_storage",
              "ALTER TABLE audit_archive_blocks ALTER COLUMN payload SET STORAGE EXTERNAL",
              "SELECT coalesce(bool_and(a.attstorage = 'e'), false) FROM pg_attribute a "
              "JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace "
              "WHERE c.relname = 'audit_archive_blocks' AND n.nspname = current_schema() AND a.attname = 'payload'"),
    # The recording levels keep a shortened address, and the fingerprint of a name typed at a failed sign-in,
    # in audit_logs.recorded (app/core/audit_privacy.py); the Events filters and the most active addresses
    # look them up by value. Only rows recorded in another form than the value have the column set.
    create_index("ix_audit_logs_recorded_ip",
                 "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_audit_logs_recorded_ip ON audit_logs "
                 "((recorded->>'ip')) WHERE recorded IS NOT NULL"),
    create_index("ix_audit_logs_recorded_signin_name",
                 "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_audit_logs_recorded_signin_name ON audit_logs "
                 "((recorded->>'signin_name')) WHERE recorded IS NOT NULL"),
    # The rows a compliance case wrote (audit_logs.case_id): a case's own log, and what the pruner keeps for
    # it. Only those rows have the column set, so the index is partial and small.
    create_index("ix_audit_logs_case_id",
                 "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_audit_logs_case_id ON audit_logs (case_id) "
                 "WHERE case_id IS NOT NULL"),
    # What PostgreSQL looks for at every row that is deleted, because it names the row. Without an index it reads the
    # whole table through each time. A new database has these from the start (app/core/models.py). Partial: a row that
    # names nothing is not looked for.
    #
    # The shares and public links of a file or a folder, which go with it: 2,000 files were deleted in 3 s with 10,000
    # shares and 10,000 links in the deployment, and in 0.14 s with these.
    create_index("idx_share_target_file",
                 "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_share_target_file ON shares (target_file_id) "
                 "WHERE target_file_id IS NOT NULL"),
    create_index("idx_share_target_folder",
                 "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_share_target_folder ON shares (target_folder_id) "
                 "WHERE target_folder_id IS NOT NULL"),
    create_index("idx_public_link_target_file",
                 "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_public_link_target_file ON public_links "
                 "(target_file_id) WHERE target_file_id IS NOT NULL"),
    create_index("idx_public_link_target_folder",
                 "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_public_link_target_folder ON public_links "
                 "(target_folder_id) WHERE target_folder_id IS NOT NULL"),
    # The files an account added or changed last, which stay without its name, and its messages, which go with it. Once
    # for each account deleted, but these are a deployment's largest tables: 1.2 GB were read with a million of each.
    create_index("idx_file_uploaded_by",
                 "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_file_uploaded_by ON files (uploaded_by) "
                 "WHERE uploaded_by IS NOT NULL"),
    create_index("idx_file_modified_by",
                 "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_file_modified_by ON files (modified_by) "
                 "WHERE modified_by IS NOT NULL"),
    create_index("idx_chat_message_sender",
                 "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_chat_message_sender ON chat_messages (sender_id) "
                 "WHERE sender_id IS NOT NULL"),
    # The files at the top of one vault, asked for by every page that shows it, every few seconds: without this
    # PostgreSQL goes through those at the top of every vault, or through all the files of the one.
    create_index("idx_file_vault_folder",
                 "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_file_vault_folder ON files (vault_id, folder_id)"),
    # What somebody claimed of what was shared with them: asked for whenever they open a vault that is not theirs, and
    # when their account is deleted. Without it, every claim of the deployment is read for that.
    create_index("idx_share_claim_user",
                 "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_share_claim_user ON share_claims (user_id)"),
]

_STATE_SQL = text(
    "SELECT i.indisvalid FROM pg_class c "
    "JOIN pg_index i ON i.indexrelid = c.oid "
    "JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE c.relname = :name AND n.nspname = current_schema()"
)
_LOCK_SQL = text("SELECT pg_try_advisory_lock(:cls, 1)")
_UNLOCK_SQL = text("SELECT pg_advisory_unlock(:cls, 1)")
# A transaction that has been open for as long as a build waits for one, and still reads as the database was then.
_OLD_READER_SQL = text(
    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() "
    "AND pid <> pg_backend_pid() AND backend_type = 'client backend' AND backend_xmin IS NOT NULL "
    "AND xact_start < clock_timestamp() - :ms * interval '1 millisecond')"
)


def index_state(conn, name: str) -> str:
    """``absent`` | ``valid`` | ``invalid`` (a build in progress, or one that was interrupted)."""
    row = conn.execute(_STATE_SQL, {"name": name}).first()
    if row is None:
        return "absent"
    return "valid" if row[0] else "invalid"


def run_step(conn, step: Step, announce=None) -> str:
    """Run one step on an AUTOCOMMIT connection. Returns ``present`` (nothing to do), ``built``,
    ``rebuilt`` (one there was, or an invalid leftover, was dropped first), ``dropped``, ``absent`` (nothing to drop),
    ``applied``, ``busy`` (another process is at work), ``waiting`` (a build, beside a transaction open for long) or
    ``failed`` (it ran and did not take effect). Raises what the database raises; the caller logs it.
    ``announce(step)`` is called just before the step changes anything."""
    params = {"cls": _LOCK_CLASS}
    # Before anything that could wait: the advisory lock itself never waits (pg_try_advisory_lock).
    conn.execute(text(f"SET lock_timeout = {int(LOCK_TIMEOUT_MS)}"))
    if not conn.execute(_LOCK_SQL, params).scalar():
        return "busy"
    try:
        if step.kind in (CREATE_INDEX, REBUILD_INDEX):
            state = index_state(conn, step.name)
            if state == "valid" and step.kind == CREATE_INDEX:
                return "present"
            if conn.execute(_OLD_READER_SQL, {"ms": LOCK_TIMEOUT_MS}).scalar():
                return "waiting"
            if announce is not None:
                announce(step)
            leftover = text(f"DROP INDEX CONCURRENTLY IF EXISTS {step.name}")
            if state != "absent":
                conn.execute(leftover)
            try:
                conn.execute(text(step.sql))
            except Exception:
                try:
                    conn.execute(leftover)
                except Exception:  # noqa: BLE001 - the next try drops it; the build's own failure is the one to tell
                    pass
                raise
            if index_state(conn, step.name) != "valid":
                return "failed"
            return "rebuilt" if state != "absent" else "built"
        if step.kind == DROP_INDEX:
            if index_state(conn, step.name) == "absent":
                return "absent"
            if announce is not None:
                announce(step)
            conn.execute(text(step.sql))
            return "dropped" if index_state(conn, step.name) == "absent" else "failed"
        if step.kind == STATEMENT:
            if conn.execute(text(step.done_sql)).scalar():
                return "present"
            if announce is not None:
                announce(step)
            conn.execute(text(step.sql))
            return "applied" if conn.execute(text(step.done_sql)).scalar() else "failed"
        raise ValueError(f"{step.name}: unknown kind {step.kind!r}")
    finally:
        try:
            conn.execute(_UNLOCK_SQL, params)
        except Exception:  # noqa: BLE001 - the connection is discarded, which releases it anyway
            pass


def _say(message: str) -> None:
    try:
        print(message, flush=True)
    except Exception:  # noqa: BLE001 - a console that cannot take the line loses it
        pass


def _announce(step: Step) -> None:
    _say(f"Background maintenance: {step.name} ({step.kind}) is running; the app serves meanwhile")


def run_steps(engine, steps: Optional[list] = None) -> dict:
    """Run each step, one connection each. Never raises; returns name -> outcome (``skipped`` on a database
    other than Postgres, which none of this is for)."""
    steps = list(STEPS if steps is None else steps)
    if getattr(getattr(engine, "dialect", None), "name", "") != "postgresql":
        return {step.name: "skipped" for step in steps}
    outcomes = {}
    for step in steps:
        conn = None
        why = "it did not take effect"
        try:
            conn = engine.connect().execution_options(isolation_level="AUTOCOMMIT")
            outcomes[step.name] = run_step(conn, step, announce=_announce)
        except Exception as exc:  # noqa: BLE001 - maintenance never takes anything down
            outcomes[step.name] = "failed"
            why = type(exc).__name__
        finally:
            if conn is not None:
                # Discarded rather than returned to the pool: it is in autocommit with this lock timeout,
                # and may still hold the step's lock if the unlock did not get through.
                try:
                    conn.invalidate()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass
        if outcomes[step.name] in ("built", "rebuilt", "dropped", "applied"):
            _say(f"[OK] Background maintenance: {step.name} {outcomes[step.name]}")
        elif outcomes[step.name] == "waiting":
            _say(f"Background maintenance: {step.name} waits for a transaction that has been open for long (a "
                 "backup?); it is tried again later")
        elif outcomes[step.name] == "failed":
            _say(f"Warning: background maintenance step {step.name} did not complete ({why}); it is tried "
                 "again later")
    return outcomes


def start_background(get_engine, steps: Optional[list] = None, *, retry_seconds: Optional[float] = None,
                     stop: Optional[threading.Event] = None) -> threading.Thread:
    """Run the steps on a daemon thread and return at once, so startup never waits for them. A step that is
    not done is tried again, first after ``retry_seconds``; a stop during a step ends the thread with the
    process, and the next start picks up what is left."""
    todo = list(STEPS if steps is None else steps)
    wait = RETRY_SECONDS if retry_seconds is None else retry_seconds
    stop = stop or threading.Event()

    def _run():
        try:
            engine = get_engine()
        except Exception as exc:  # noqa: BLE001 - nothing to run the steps on
            _say(f"Warning: background maintenance did not run ({type(exc).__name__}); the next start "
                 "tries again")
            return
        pending, again = todo, wait
        while True:
            outcomes = run_steps(engine, pending)
            pending = [step for step in pending if outcomes.get(step.name) in ("failed", "waiting", "busy")]
            if not pending or stop.wait(again):
                return
            again = min(2 * again, RETRY_AT_MOST_SECONDS)

    thread = threading.Thread(target=_run, name="background-maintenance", daemon=True)
    thread.start()
    return thread
