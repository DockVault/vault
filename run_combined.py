"""Combined entrypoint: run the FastAPI web/API server AND (optionally) the SFTP server
in ONE container.

Used to run one container that serves BOTH the web app
(port 8000) and SFTP (port 2222) backed by the SAME storage/keys volume and the SAME
database — the two processes interoperate exactly as the split dev-stack containers do
(shared /app/storage + /app/keys, the same DATABASE_URL, ENCRYPTION_KEY, JWT_SECRET_KEY,
and Redis). Running them in one process tree avoids the separate-volume problem that
would otherwise stop the web and SFTP halves from sharing files.

The SFTP half starts ONLY when RUN_SFTP is truthy in the environment (a managing operator
sets it for a combined deployment). Without it, this launcher runs the web app alone — so a
vault image used as a plain web component (e.g. one service among several) does not
spin up an unpublished SFTP listener or couple its liveness to one.

If a running child exits, this launcher terminates the other and exits non-zero so the
container's restart policy recreates the whole thing — rather than silently running
degraded with one half down (the image HEALTHCHECK only probes the HTTP /health).

Where the deployment serves the administration on demand only (ADMIN_SURFACE=on_demand), this
launcher also runs the administration's own process when the server's operator asks for it from
the host, for the time asked, and stops it at that time or when asked
(app/core/admin_on_demand.py). That process is not one of the two above: its exit never takes the
container down, and it is never started again by itself. No other way of running the vault (the
split profile, a command of its own) can start it.

The dev stack and the bundle composer run the two processes as separate containers by
overriding the command, so this default-CMD launcher does not affect them.
"""
import logging
import logging.handlers
import os
import queue
from datetime import datetime, timezone
import signal
import subprocess
import sys
import threading
import time
import urllib.request

from app.core.data_requirements import DATABASE_WAIT_SECONDS
from app.core import admin_on_demand

# (target, Popen) for each supervised child.
_PROCS: list = []

# The administration on demand (admin_on_demand.Supervisor), where the deployment serves it so; None otherwise.
_ADMIN = None

#: How long SFTP waits for the API to be ready. The API's start first waits up to
#: DATABASE_WAIT_SECONDS for a database it cannot reach yet (after a host restart the database starts
#: with the vault), and only then runs the schema step SFTP relies on; the margin is the time the rest
#: of that start takes, the whole wait before the database wait existed.
API_START_MARGIN_SECONDS = 60.0
API_READY_SECONDS = DATABASE_WAIT_SECONDS + API_START_MARGIN_SECONDS

# Seams for the tests, which run the wait on a clock of their own.
_clock = time.monotonic
_sleep = time.sleep

# Serialize the tagging writers so a web line and an sftp line can never interleave mid-line
# on the shared parent stdout.
_STDOUT_LOCK = threading.Lock()

# --- log sink ---------------------------------------------------------------------
# The API server that serves the pull endpoint runs as a SEPARATE child process; it
# cannot read this launcher's stdout (where the tagged lines go for `docker logs`) nor the
# other child's stdout. So we ALSO append every tagged line to a bounded, rotating FILE that
# the in-container API can tail. Writing to that file must NEVER block a `_pump` reader — a
# blocked reader lets the child's ~64 KB stdout pipe fill and wedges the whole container — so
# the pumps only `put_nowait` onto a bounded queue (dropping on overflow), and a dedicated
# daemon thread does the actual (potentially slow) disk write. The file is best-effort: if its
# directory is not writable the sink is simply disabled and stdout tagging is unaffected.
_SINK_PATH = os.environ.get("LOG_PULL_SINK_PATH", "./logs/combined.log")
# The file and its two older copies hold LOG_PULL_SINK_MAX_MB in all (15 by default), split evenly: the same
# limits the API's own writer uses (app/services/log_sink.py), which imports only the standard library, and
# pydantic to read the line as the app's configuration reads it.
from app.core.address_text import clean_log_files  # noqa: E402
from app.services.log_sink import sink_limits  # noqa: E402

_SINK_MAX_BYTES, _SINK_BACKUPS = sink_limits()
_SINK_QUEUE: "queue.Queue[str]" = queue.Queue(maxsize=20000)
_sink_logger = None


def _truthy(v) -> bool:
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def _init_sink() -> None:
    """Best-effort: set up the size-capped rotating sink file. Leaves the sink disabled
    (``_sink_logger`` None) if the directory is not writable — the pumps then skip it and keep
    tagging stdout, so a read-only-logs deployment degrades to 'operator docker-logs only'."""
    global _sink_logger
    try:
        d = os.path.dirname(_SINK_PATH) or "."
        os.makedirs(d, exist_ok=True)
        clean_log_files(_SINK_PATH, _SINK_BACKUPS)      # in a vault told to keep no addresses, once
        handler = logging.handlers.RotatingFileHandler(
            _SINK_PATH, maxBytes=_SINK_MAX_BYTES, backupCount=_SINK_BACKUPS, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))  # store the raw tagged line
        lg = logging.getLogger("dockvault.logsink")
        lg.setLevel(logging.INFO)
        lg.propagate = False
        lg.handlers = [handler]
        _sink_logger = lg
    except Exception:  # noqa: BLE001 — sink is optional; never block startup on it
        _sink_logger = None


def _sink_writer_loop() -> None:
    """Drain the sink queue to disk on a dedicated daemon thread, so the `_pump` readers never
    block on file I/O. Ends when a ``None`` sentinel is enqueued (shutdown)."""
    while True:
        rec = _SINK_QUEUE.get()
        if rec is None:
            return
        if _sink_logger is not None:
            try:
                _sink_logger.info(rec)
            except Exception:  # noqa: BLE001 — a failed disk write must not kill the writer
                pass


# ISO-8601 UTC with millisecond-ish resolution; the trailing Z marks UTC.
_SINK_TS_FMT = "%Y-%m-%dT%H:%M:%S.%fZ"


def _sink_line(label: str, line: str, ts: str) -> str:
    """The stored sink line: the ``[service]`` tag FIRST (so filter_service_lines can match a
    line-start prefix), then the timestamp, then the child's raw line. The pulled log is a
    security-operational record, and a child line usually carries no time of its own -- ``docker
    logs -t`` can add one for the stdout stream, but the pulled file could not -- so the sink
    stamps each line as it captures it. Kept AFTER the tag on purpose: putting it first would
    break the per-service prefix match the log-pull API relies on."""
    return f"[{label}] {ts} " + line.rstrip("\r\n")


def _sink_emit(label: str, line: str) -> None:
    """Enqueue a tagged, timestamped line for the sink WITHOUT blocking. Drops the line if the
    queue is full (a slow/failed disk must never stall a pump). No-op when the sink is disabled."""
    if _sink_logger is None:
        return
    try:
        ts = datetime.now(timezone.utc).strftime(_SINK_TS_FMT)
        _SINK_QUEUE.put_nowait(_sink_line(label, line, ts))
    except queue.Full:
        pass  # drop under sustained pressure rather than block the pump
    except Exception:  # noqa: BLE001
        pass


def _pump(label: str, stream) -> None:
    """Continuously drain a child's merged stdout/stderr, re-emitting each line with a
    ``[label]`` tag so ``docker logs`` (and the operator's per-service log view) can tell the
    web and SFTP halves apart in the single combined container.

    This reader MUST never stop draining while the child is alive: a child writes to a pipe
    with a small kernel buffer (~64 KB), so if this loop blocked or died the child would hang
    on its next write with the whole container wedged. Therefore every per-line write is
    guarded and the loop only ends at EOF (child exit / stream close)."""
    try:
        for line in stream:  # text mode -> one line per newline, WITH the trailing '\n'
            try:
                with _STDOUT_LOCK:
                    sys.stdout.write(f"[{label}] {line}")
                    sys.stdout.flush()
            except Exception:  # noqa: BLE001 — never stop draining because a write failed
                pass
            _sink_emit(label, line)  # non-blocking; the disk write happens on the writer thread
    except Exception:  # noqa: BLE001 — stream closed/errored; the supervise loop handles exit
        pass


def _spawn(target: str, label: str) -> None:
    """Start a supervised child, tagging each of its log lines ``[label]`` via a daemon reader
    thread. stderr is merged into stdout so one reader tags everything the child emits;
    PYTHONUNBUFFERED keeps lines timely (a per-block buffer would defeat the tag); text mode
    with errors='replace' means a stray non-UTF-8 byte can't kill the reader (and risk a
    pipe-fill hang). ``target`` is a module name run via ``python -m`` (the packaged
    servers), or a script path when it ends in ``.py`` (used by tests; note a script run by
    path gets its OWN directory as sys.path[0], so package-importing modules under
    app/ must use the module form)."""
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    argv = [sys.executable, target] if target.endswith(".py") else [sys.executable, "-m", target]
    p = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
        text=True,
        bufsize=1,
        encoding="utf-8",
        errors="replace",
    )
    threading.Thread(target=_pump, args=(label, p.stdout), daemon=True).start()
    _PROCS.append((target, p))


ADMIN_TARGET = "app.api.admin_server"


def _spawn_admin(extra_env: dict, target: str = ADMIN_TARGET):
    """Start the administration's own process, as _spawn starts a child (its lines tagged ``[admin]``), with
    ``extra_env`` over this launcher's environment and its standard input a pipe it takes its stop on. Not in _PROCS:
    its exit never stops the container."""
    env = dict(os.environ)
    env.update(extra_env)
    env["PYTHONUNBUFFERED"] = "1"
    argv = [sys.executable, target] if target.endswith(".py") else [sys.executable, "-m", target]
    p = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
        text=True,
        bufsize=1,
        encoding="utf-8",
        errors="replace",
    )
    threading.Thread(target=_pump, args=("admin", p.stdout), daemon=True).start()
    return p


def mark_boot() -> str:
    """Give this start of the launcher an id of its own, for the children: a run of the administration on demand
    records the start it belongs to, and the web process's start closes a run another start left open. Written every
    time, over whatever the environment held. Must run BEFORE the first _spawn. Returns it."""
    import secrets
    boot = secrets.token_hex(16)
    os.environ[admin_on_demand.BOOT_ENV] = boot
    return boot


def start_admin_on_demand(boot: str):
    """The administration on demand's supervisor, where ADMIN_SURFACE=on_demand and its run directory could be made
    afresh; None otherwise (then the host command finds no launcher to ask, and says so)."""
    global _ADMIN
    _ADMIN = None
    if not admin_on_demand.on_demand(os.environ):
        return None
    problem = admin_on_demand.prepare_run_dir(admin_on_demand.RUN_DIR)
    if problem:
        print(f"[run_combined] the administration on demand cannot be started here: {problem}", flush=True)
        return None
    try:
        port = int(admin_on_demand.env_value(os.environ, "ADMIN_API_PORT", "8001").strip())
    except ValueError:
        port = 8001
    _ADMIN = admin_on_demand.Supervisor(admin_on_demand.RUN_DIR, ceiling=admin_on_demand.ceiling_minutes(os.environ),
                                        port=port, boot=boot, spawn=_spawn_admin, ready=_api_answers)
    _ADMIN.tick()      # the state, at once: the host command reads it to know a launcher runs
    return _ADMIN


def mark_sink_active() -> bool:
    """Tell the children that a log sink is actually being written, and where.

    The API serves the authenticated log pull by reading the sink file, but it is a CHILD of this
    launcher and cannot otherwise tell whether anything is writing one. Only this launcher writes
    it, so every other shape — the dev stack and both `split` profiles, which start
    ``app.api.api_server`` directly — has no sink at all. Without a marker the API cannot
    distinguish "no lines yet" from "nothing will ever write lines", and the admin panel hands out
    a command that returns 200 with an empty list forever.

    Deliberately set from ``_sink_logger`` rather than from "did we intend to have a sink", so a
    sink that failed to initialise (an unwritable logs directory under a read-only root filesystem,
    which ``_init_sink`` swallows by design) also reports unavailable rather than pretending.

    It also names WHICH components are actually written, because a sink existing does not mean
    every component flows into it: the SFTP child is spawned only when RUN_SFTP is truthy, and the
    shipped default leaves it empty. Reporting a bare "sink active" there would tell an operator
    that SFTP logs are collected when nothing writes a single ``[sftp]`` line — reproducing, for
    that component, exactly the dead end this marker exists to prevent.

    These are internal parent-to-child markers, not operator settings: they are exported into the
    environment the children inherit, and nothing outside this process tree should set them. But
    the whole ``.env`` reaches the container via ``env_file``, so a stale value COULD be inherited
    from outside — hence the explicit clear on the failure path rather than a bare early return,
    which would leave a forged marker in place precisely when the sink is broken.

    Must run BEFORE the first _spawn, which snapshots os.environ per child. Returns whether a sink
    was marked active.
    """
    # Unambiguous "the launcher owns log capture" marker, set whenever run_combined runs (even if its
    # own sink file failed to init — the launcher still captures stdout via _pump). The API child
    # reads this to STAND DOWN from self-writing its own [web] sink, so the two shapes never both
    # write. Distinct from VAULT_LOG_SINK_ACTIVE (which a stale .env could forge); this one is only
    # ever set here, in-process, right before the children are spawned.
    os.environ["VAULT_LOG_SINK_OWNER"] = "run_combined"
    if _sink_logger is None:
        os.environ.pop("VAULT_LOG_SINK_ACTIVE", None)
        os.environ.pop("VAULT_LOG_SINK_COMPONENTS", None)
        return False
    os.environ["VAULT_LOG_SINK_ACTIVE"] = "1"
    # `web` is always spawned; `sftp` only under RUN_SFTP. Ordered and comma-separated so the
    # reader can treat it as a plain set.
    components = ["web"] + (["sftp"] if _truthy(os.environ.get("RUN_SFTP")) else [])
    os.environ["VAULT_LOG_SINK_COMPONENTS"] = ",".join(components)
    return True


def mark_sftp_in_container() -> bool:
    """Tell the children that SFTP, if this deployment runs it, runs in THIS container.

    This launcher is the only one that serves both halves from one container, so it is the only
    place the marker is true — the split profile starts ``app.api.api_server`` directly and its
    SFTP server lives in a separate container. ``/health`` reads the marker before probing
    loopback for SFTP; without it the api-only container probes itself, finds nothing, and
    reports a subsystem it was never asked to run as broken. Returns whether it was set."""
    if not _truthy(os.environ.get("RUN_SFTP")):
        return False
    os.environ["VAULT_SFTP_IN_CONTAINER"] = "1"
    return True


def mark_combined_sftp() -> str:
    """Tell the children whether this launcher starts an SFTP server beside them: ``on`` or ``off``.

    Some changes the web app makes are safe only while no SFTP server of an older release can act on the
    same data (app/core/sftp_versions.py). An SFTP server of this release records its version; one of an
    older release does not, so when none has recorded itself the web app has to know whether one may be
    running unseen. Only this launcher can say that none is: it serves both halves from one container
    and starts SFTP only under RUN_SFTP. A web process started any other way (the split profile, the
    trial compose) has an SFTP container beside it, gets no marker, and assumes one may be running.

    Written every time, over whatever the environment held, so a value inherited from .env never stands
    here. Must run BEFORE the first _spawn, which snapshots os.environ per child. Returns the value."""
    value = "on" if _truthy(os.environ.get("RUN_SFTP")) else "off"
    os.environ["VAULT_COMBINED_SFTP"] = value
    return value


def _wait_api_ready(timeout: float = API_READY_SECONDS) -> bool:
    """Poll the API's /health until it answers, so the SFTP server starts only AFTER the
    API's lifespan has created/migrated the schema the SFTP path reads. Returns False on
    timeout (we start SFTP anyway — it fails closed on DB errors, never serving stale), and
    at once when the API process has exited.

    The bound covers the API's own wait for its database (API_READY_SECONDS): with a shorter
    one, a database that answered late in that wait let SFTP start before the schema step ran.

    Probes the scheme the API actually serves: the combined secure deployment terminates TLS
    in-process (API_USE_HTTPS=true), so a plain-http probe would never succeed and SFTP would
    only start after the full timeout (the schema gate defeated). Verification is off — this is
    a same-container liveness probe against a possibly self-signed / public-SAN cert, not a
    trust decision (mirrors the image HEALTHCHECK)."""
    deadline = _clock() + timeout
    while _clock() < deadline:
        # Stop early if the API process already died — the supervise loop will handle it.
        if _PROCS and _PROCS[0][1].poll() is not None:
            return False
        if _api_answers(timeout=3):
            return True
        _sleep(1)
    return False


def _api_answers(timeout: float = 1.0) -> bool:
    """One probe of the API's /health: whether it answers 200 (its start, the schema step included, is done)."""
    https = _truthy(os.environ.get("API_USE_HTTPS"))
    url = ("https" if https else "http") + "://localhost:8000/health"
    ctx = None
    if https:
        import ssl
        # Nothing is verified here, so the system's list of authorities is not loaded either: ssl.create_default_context
        # reads all of it, once a second while the API starts, and this process kept some of that for good.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(url, timeout=timeout, context=ctx) as r:
            return r.status == 200
    except Exception:  # noqa: BLE001 — not up yet
        return False


def _terminate_all() -> None:
    procs = list(_PROCS)
    admin = None
    if _ADMIN is not None:
        try:
            admin = _ADMIN.shutdown()      # SIGTERM: it closes its run as it exits
        except Exception:  # noqa: BLE001
            admin = None
    if admin is not None:
        procs.append(("admin", admin))
    for _label, p in _PROCS:
        if p.poll() is None:
            try:
                p.terminate()
            except Exception:  # noqa: BLE001
                pass
    deadline = time.monotonic() + 10
    for _label, p in procs:
        while p.poll() is None and time.monotonic() < deadline:
            time.sleep(0.2)
    for _label, p in procs:
        if p.poll() is None:
            try:
                p.kill()
            except Exception:  # noqa: BLE001
                pass


def exit_line(label: str, rc: int) -> str:
    """What the log says of a child that exited. A web or SFTP server this launcher is still running ended by
    signal 9 (SIGKILL; the launcher sends it only once it is stopping): the system ended it, most likely because
    the container ran out of memory, and the line says how much the container may use. Docker's own out-of-memory
    flag stays false then (the child is not the container's first process), so this line is the only trace."""
    if rc == -getattr(signal, "SIGKILL", 9):
        try:
            from app.core.memory_limit import as_said
            said = as_said()
        except Exception:  # noqa: BLE001 -- the line is said without the memory; the launcher stops as it must
            said = "how much this container may use could not be read"
        return f"{label} was stopped by the system (signal 9), most likely for lack of memory: {said}"
    return f"{label} exited with code {rc}"


def _on_signal(signum, _frame):
    _terminate_all()
    sys.exit(128 + signum)


def main() -> None:
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    # Set up the log sink (best-effort) and its writer thread BEFORE spawning children,
    # so no tagged line is enqueued with no drainer running (the bounded queue would just fill
    # and drop — safe — but starting the writer first captures early startup lines too).
    _init_sink()
    threading.Thread(target=_sink_writer_loop, daemon=True).start()
    # The markers must run BEFORE the first spawn — _spawn snapshots os.environ per child.
    mark_sink_active()
    mark_sftp_in_container()
    mark_combined_sftp()
    boot = mark_boot()
    # The administration on demand's run directory, made afresh before any child starts.
    admin = start_admin_on_demand(boot)
    # Start the API first — its lifespan runs the schema create/migrations the SFTP
    # server relies on.
    _spawn("app.api.api_server", "web")
    if _truthy(os.environ.get("RUN_SFTP")):
        # Wait for the API to be ready (schema migrated) before starting SFTP, so an
        # early SFTP client can't hit a not-yet-migrated DB. Bounded; falls through on
        # timeout (SFTP fails closed on DB errors rather than serving wrong data).
        if _wait_api_ready():
            if admin is not None:
                admin.note_ready()
        else:
            print("[run_combined] API not ready within timeout; starting SFTP anyway", flush=True)
        _spawn("app.sftp.sftp_server", "sftp")
    # Supervise: if a running child exits, take the whole container down so it restarts
    # (don't limp along with only one half running). The administration on demand is looked
    # after in the same loop, at least once a second; its exit stops nothing else.
    while True:
        for label, p in _PROCS:
            rc = p.poll()
            if rc is not None:
                print(f"[run_combined] {exit_line(label, rc)}; stopping the container", flush=True)
                _terminate_all()
                sys.exit(rc if rc != 0 else 1)
        if admin is not None:
            admin.tick()
            time.sleep(0.5)
        else:
            time.sleep(2)


if __name__ == "__main__":
    main()
