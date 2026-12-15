"""Whether each of the vault's server processes still runs its detection: a heartbeat in Redis, read by /health.

Each server process, the web server and the SFTP server, writes a key of its own to Redis (``beat``), at its start
and then every hour (BEAT_SECONDS), on a thread of its own (``Beater``). Redis removes the key TTL_SECONDS after its
last write, so a process that stops beating, hangs, or lost the thread that beats loses its key, and nothing has to
notice the process to know: the key is gone. A write that fails is tried again RETRY_SECONDS later.

The web server's /health reads the heartbeats it answers for (``watch``): its own, and the SFTP server's when that
runs in the same container (the combined launcher, run_combined.py, gives both the same start id, so the web server
can name the SFTP server's key) or, in the split layout, in a container of its own (that server writes under the fixed
SPLIT_INSTANCE, and the web container reads it when its compose file sets SPLIT_ENV). A key found absent, on every reading, for GRACE_SECONDS while Redis answered is a
heartbeat missing. That wait is longer than any live process takes to write its key again, so neither a process
that is still starting nor a Redis that restarted and lost every key (the shipped compose files keep Redis in memory
only) reads as a missing heartbeat. A missing heartbeat makes /health report ``degraded`` (its shape unchanged), and
raises one alert, through the one way a detection goes out (app/core/tripwire.py, detector ``heartbeat``), once for
each time a heartbeat goes missing, never once for each request; it is raised again only after the heartbeat was
found again.

/health answers anyone, so it says only ``degraded``, never why. The reason (which server's heartbeat is missing, when
this process last found it and since when it is missing) is the signed-in administrators' (``status``, behind
GET /detection/status, which the dashboard's System Status card reads).

When Redis is down nothing is read or written (the rate limiter's breaker is open, or /health's own probe failed):
/health is degraded for Redis already, as before, and a reading that could not be made counts for nothing, so the
wait starts over once Redis answers. Nothing here raises to its caller.

A process that writes no heartbeat as the web server reads none (``beating``): the administration's own process on
demand (app/api/admin_server.py), which serves /health too, answers it as before.
"""
from __future__ import annotations

import hashlib
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Tuple

from app.core import tripwire
from app.core.admin_on_demand import BOOT_ENV

# Each process's key: PREFIX, its role, ":" and its instance.
PREFIX = "tripwire:heartbeat:"
WEB, SFTP = "web", "sftp"
ROLES = (WEB, SFTP)

# A process writes its key this often, and sooner after a write that failed...
BEAT_SECONDS = 3600
RETRY_SECONDS = 60
# ...and Redis removes the key this long after its last write: one beat, and a margin for writes that failed.
TTL_SECONDS = BEAT_SECONDS + 600
# A key absent for this long, on every reading of it, is a heartbeat missing: no live process waits this long between
# two writes, whether it just started or Redis just lost every key.
GRACE_SECONDS = TTL_SECONDS

# What a reading finds for each heartbeat: there; absent, but not for long enough to say so; missing.
FRESH, WAITING, MISSING = "fresh", "waiting", "missing"
# What the administrators' status says of a heartbeat when Redis could not be read.
UNKNOWN = "unknown"

# This process's instance (the web server's).
INSTANCE = uuid.uuid4().hex
_INSTANCE_FORM = re.compile(r"[0-9a-f]{8,64}")
# An SFTP server not started by the combined launcher (the split profile's own container) writes under this fixed
# instance, the same across its restarts; the web container reads it when its compose file sets SPLIT_ENV to SPLIT.
# Set by the compose file, never an operator's setting: a layout whose SFTP container is missing is then degraded.
SPLIT_ENV = "DOCKVAULT_SFTP_CONTAINER"
SPLIT = "split"
SPLIT_INSTANCE = SPLIT

# The detector whose detection a missing heartbeat is: no mode, it watches the others.
DETECTOR = tripwire.register(tripwire.Detector(
    id="heartbeat", action=tripwire.HEARTBEAT_MISSING, label="A server process stopped beating",
    meaning="a part of the vault stopped, hung or lost its heartbeat, so what its detectors notice may not be seen",
    self_test={"event": "heartbeat_self_test"},
    # Its event names the server that stopped (web_heartbeat_missing, sftp_heartbeat_missing, see _alert): two servers
    # stopped are two alerts, not one and a repeat of it.
    fold_on=("event",)))


def key(role: str, instance: str) -> str:
    return f"{PREFIX}{role}:{instance}"


def _launched_sftp(environ=None) -> Optional[str]:
    """The instance of the SFTP server the combined launcher starts, made from the launcher's start id
    (app/core/admin_on_demand.py, BOOT_ENV), which the web server beside it holds too; None without a start id."""
    boot = str((os.environ if environ is None else environ).get(BOOT_ENV) or "").strip().lower()
    if _INSTANCE_FORM.fullmatch(boot):
        return hashlib.sha256(f"{PREFIX}{SFTP}:{boot}".encode("ascii")).hexdigest()[:32]
    return None


def split_layout(environ=None) -> bool:
    """Whether this container's compose file says its SFTP server runs in a container of its own (SPLIT_ENV)."""
    return str((os.environ if environ is None else environ).get(SPLIT_ENV) or "").strip().lower() == SPLIT


def instance_for(role: str, environ=None) -> str:
    """The instance a process of ``role`` writes its key under. The SFTP server started by the combined launcher uses
    one made from the launcher's start id, so it and the web server beside it name the same key; never the start id
    itself, which the administration's records keep. Any other SFTP server, the fixed SPLIT_INSTANCE (the split
    profile's container, which the web container reads when marked). The web server, its own INSTANCE."""
    if role == SFTP:
        return _launched_sftp(environ) or SPLIT_INSTANCE
    return INSTANCE


def _breaker_open() -> bool:
    """Whether this process skips Redis after an outage (the rate limiter's breaker), as every best-effort use does."""
    try:
        from app.core.rate_limiter import redis_circuit_open
        return bool(redis_circuit_open())
    except Exception:  # noqa: BLE001 - cannot tell: try Redis, which fails on its own
        return False


def _main_client():
    """The server's Redis client, or None while this process has not started its runtime (asking for the client then
    would start it from a background thread: app/core/database.py, started_session)."""
    from app.core.config import runtime_is_initialized
    if not runtime_is_initialized():
        return None
    from app.core.database import redis_client
    return redis_client


def beat(role: str, instance: str, *, redis=None, now: Optional[float] = None) -> bool:
    """Write the key of the process ``role``/``instance``, to live TTL_SECONDS. False when it was not written: Redis
    failed, or is skipped (the breaker is open), or this process has not started its runtime. Never raises."""
    try:
        r = redis
        if r is None:
            if _breaker_open():
                return False
            r = _main_client()
            if r is None:
                return False
        r.set(key(role, instance), str(int(time.time() if now is None else now)), ex=TTL_SECONDS)
        return True
    except Exception:  # noqa: BLE001 - the next turn tries again sooner
        return False


def read(expected: List[Tuple[str, str]], r) -> Dict[Tuple[str, str], bool]:
    """Whether each heartbeat of ``expected`` ((role, instance) pairs) is in Redis now, in one round trip. Raises when
    Redis cannot be read."""
    pipe = r.pipeline(transaction=False)
    for role, instance in expected:
        pipe.exists(key(role, instance))
    found = pipe.execute()
    return {pair: bool(answer) for pair, answer in zip(expected, found)}


# --------------------------------------------------------------------------- what this process reads

def _in_background(fn: Callable[[], None]) -> None:
    threading.Thread(target=fn, name="tripwire-heartbeat-alert", daemon=True).start()


def _alert(role: str) -> None:
    """The detection a missing heartbeat is, on a thread of its own: nothing that reads waits for it."""
    evidence = {"event": f"{role}_heartbeat_missing"}
    _in_background(lambda: tripwire.emit(DETECTOR.id, tripwire.WARNING, evidence))


class Watch:
    """This process's reading of the heartbeats: since when each was found absent, and which were found missing and
    alerted, so a heartbeat that stays missing is alerted once. For the administrators' status, also when each was
    last found and since when it is missing, on the wall clock."""

    def __init__(self, grace: float = GRACE_SECONDS):
        self.grace = grace
        self._lock = threading.Lock()
        self._absent_since: Dict[Tuple[str, str], float] = {}
        self._alerted: set = set()
        self._seen_at: Dict[Tuple[str, str], float] = {}
        self._missing_at: Dict[Tuple[str, str], float] = {}

    def observe(self, found: Dict[Tuple[str, str], bool], now: Optional[float] = None) -> Dict[Tuple[str, str], str]:
        """What each heartbeat of ``found`` (pair -> in Redis) is now: FRESH, WAITING or MISSING. A heartbeat found
        MISSING for the first time since it was last found alerts (``_alert``)."""
        wall = time.time()
        now = time.monotonic() if now is None else now
        states: Dict[Tuple[str, str], str] = {}
        newly_missing: List[str] = []
        with self._lock:
            for pair in list(self._absent_since):
                if pair not in found:
                    del self._absent_since[pair]
                    self._missing_at.pop(pair, None)
            for pair, present in found.items():
                if present:
                    self._absent_since.pop(pair, None)
                    self._missing_at.pop(pair, None)
                    self._alerted.discard(pair)
                    self._seen_at[pair] = wall
                    states[pair] = FRESH
                    continue
                since = self._absent_since.setdefault(pair, now)
                if now - since < self.grace:
                    states[pair] = WAITING
                    continue
                states[pair] = MISSING
                self._missing_at.setdefault(pair, wall)
                if pair not in self._alerted:
                    self._alerted.add(pair)
                    newly_missing.append(pair[0])
        for role in newly_missing:
            _alert(role)
        return states

    def unreadable(self) -> None:
        """A reading that could not be made: what was found absent before counts for nothing (Redis may have lost
        every key meanwhile). A heartbeat already alerted is not alerted again until it was found again."""
        with self._lock:
            self._absent_since.clear()
            self._missing_at.clear()

    def times(self, pair: Tuple[str, str]) -> Tuple[Optional[float], Optional[float]]:
        """(when ``pair`` was last found, since when it is missing), on the wall clock, or None for each not known."""
        with self._lock:
            return self._seen_at.get(pair), self._missing_at.get(pair)


WATCH = Watch()


def unreadable() -> None:
    WATCH.unreadable()


# The Beater this process runs as the web server, which makes it the one that reads the heartbeats.
_web_beater: Optional["Beater"] = None


def beating() -> bool:
    """Whether this process writes its heartbeat as the web server, and so reads the heartbeats in /health."""
    return _web_beater is not None


def expected(sftp_status: str, environ=None) -> List[Tuple[str, str]]:
    """The heartbeats this process answers for: none unless it beats as the web server; then its own, and the SFTP
    server's: the one in this container when it runs here (``sftp_status`` is what app/core/health.py reports for it:
    not ``disabled``, and not ``external``, another container's) and the combined launcher started it; else, when
    this container's compose file says the SFTP server runs in a container of its own (split_layout), that one's,
    whatever RUN_SFTP says, since the profile starts that container either way."""
    if not beating():
        return []
    pairs = [(WEB, INSTANCE)]
    if sftp_status not in ("disabled", "external"):
        sftp = _launched_sftp(environ)
        if sftp is not None:
            pairs.append((SFTP, sftp))
    elif split_layout(environ):
        pairs.append((SFTP, SPLIT_INSTANCE))
    return pairs


# watch's default client: the server's own.
_SERVER_CLIENT = object()


def _reading(pairs: List[Tuple[str, str]], redis, now: Optional[float]) -> Optional[Dict[Tuple[str, str], str]]:
    """What a reading of ``pairs`` finds for each (``Watch.observe``), or None when it cannot be made."""
    r = redis
    if r is _SERVER_CLIENT:
        r = None if _breaker_open() else _main_client()
    if r is None:
        WATCH.unreadable()
        return None
    try:
        found = read(pairs, r)
    except Exception:  # noqa: BLE001 - Redis did not answer: nothing is known
        WATCH.unreadable()
        return None
    return WATCH.observe(found, now)


def watch(sftp_status: str, *, redis=_SERVER_CLIENT, now: Optional[float] = None) -> bool:
    """Read the heartbeats this process answers for: whether one is missing now. ``redis``: the client to read with
    (/health passes its probe's own short-timeout client, None when it has none); by default the server's client,
    skipped while the breaker is open. A reading that cannot be made is not a missing heartbeat (``unreadable``).
    Never raises."""
    try:
        pairs = expected(sftp_status)
        if not pairs:
            return False
        states = _reading(pairs, redis, now)
        return states is not None and MISSING in states.values()
    except Exception:  # noqa: BLE001 - a reading never fails what asked for it
        return False


def _utc(t: Optional[float]) -> Optional[str]:
    if t is None:
        return None
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def status(sftp_status: str, *, redis=_SERVER_CLIENT, now: Optional[float] = None) -> List[dict]:
    """What the signed-in administrators' status shows of the heartbeats this process answers for, which /health
    keeps to itself (it says only ``degraded``): for each, the server (``web`` or ``sftp``, never an instance's id),
    what a reading finds now (FRESH, WAITING, MISSING, or UNKNOWN when Redis could not be read), when this process
    last found it and since when it is missing (UTC times, or None when not known). A reading as watch makes, so a
    heartbeat it finds missing first alerts once, as there. Empty for a process that reads no heartbeat. Never
    raises."""
    try:
        pairs = expected(sftp_status)
        if not pairs:
            return []
        states = _reading(pairs, redis, now) or {}
        out = []
        for pair in pairs:
            seen, missing = WATCH.times(pair)
            out.append({"server": pair[0], "state": states.get(pair, UNKNOWN), "last_seen": _utc(seen),
                        "missing_since": _utc(missing)})
        return out
    except Exception:  # noqa: BLE001 - the status never fails what asked for it
        return []


# --------------------------------------------------------------------------- the beat

class Beater:
    """Writes this process's heartbeat now and every BEAT_SECONDS (RETRY_SECONDS after a write that failed), on a
    daemon thread of its own, until stopped. ``after``: called after each write (the web server's own reading)."""

    def __init__(self, role: str, instance: Optional[str] = None, *, redis=None,
                 after: Optional[Callable[[], object]] = None,
                 interval: float = BEAT_SECONDS, retry: float = RETRY_SECONDS):
        if role not in ROLES:
            raise ValueError(f"a heartbeat's role is one of {ROLES}")
        self.server = role          # web or sftp: which server this heartbeat is
        self.instance = instance or instance_for(role)
        self.interval = interval
        self.retry = retry
        self._redis = redis
        self._after = after
        self._stop = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.beats = 0

    def turn(self) -> bool:
        """One write, then ``after``. Whether the write was made. Never raises."""
        ok = beat(self.server, self.instance, redis=self._redis)
        if ok:
            self.beats += 1
        if self._after is not None:
            try:
                self._after()
            except Exception:  # noqa: BLE001
                pass
        return ok

    def wait_after(self, ok: bool) -> float:
        return self.interval if ok else self.retry

    def _run(self) -> None:
        while True:
            if self._stop.wait(self.wait_after(self.turn())):
                return

    def start(self) -> "Beater":
        self.thread = threading.Thread(target=self._run, name="tripwire-heartbeat", daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        global _web_beater
        self._stop.set()
        if _web_beater is self:
            _web_beater = None


def _web_reading() -> None:
    """The web server's own reading after each beat, so a missing heartbeat is alerted when nothing asks /health."""
    from app.core.health import check_sftp_status
    watch(check_sftp_status())


def start_web() -> Beater:
    """The web server's heartbeat, and its reading of the heartbeats it answers for in /health."""
    global _web_beater
    beater = Beater(WEB, INSTANCE, after=_web_reading)
    _web_beater = beater
    return beater.start()


def start_sftp() -> Beater:
    """The SFTP server's heartbeat."""
    return Beater(SFTP).start()
