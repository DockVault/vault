"""The administration on demand: how the host command asks for it, and how the vault's launcher runs it.

Where a deployment serves the administration on demand only (ADMIN_SURFACE=on_demand), the administration is a process
of its own (app/api/admin_server.py), run for a set time. The vault's launcher (run_combined.py, the container's first
process) owns it: it starts it, watches it, stops it at its time and when asked, and its exit never takes the container
down. The server's operator asks from the host (python -m app.core.host_operator admin-surface start --minutes N, stop,
status) through a run directory only the container's user can enter, which the launcher makes afresh at its start:

- a request is a file the host command writes there whole (written beside, then renamed), one file per request, with
  an id and a time after which it is void;
- the launcher looks for requests at least once a second, takes each (removes it), and answers in its state file, also
  written whole: whether the administration is off, starting or running (and whether it is closing), until when, on
  which port, the run's id, how the last run ended (its exit status, and whether it ever served), and the answers to
  the latest requests;
- the administration's process says it serves by a file of its own there, naming its run, once its port is bound; it
  takes its stop on its standard input ("stop <reason>"), and the end of its input stops it too.

A request that does not read is dropped, and nothing in one can raise into the launcher: every step of the launcher's
pass is guarded. A start while the administration runs answers the run as it is (never longer, never shorter); a stop
while it is off changes nothing. A run never outlives the launcher, and the launcher never starts one again by itself.
Each request is opened without blocking and read only when it is a regular file within the size limit; anything else
under a request's name (a directory, a FIFO, a socket, a link) is removed where that is safe, or left, said once, and
never counted against the requests a pass takes.

Any process running as the container's user can write in the run directory, so it can ask the launcher to start or
stop the administration, and the rows of such a run name the server's operator. It gains little by that: such a
process already reaches the database.

Standard library only: the launcher and the host command read this before anything of the app is imported.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import stat
import time
from datetime import datetime, timezone
from typing import Callable, List, Optional, Tuple

# Where the run directory is: inside the container, where the launcher, the host command and the web process all find
# it without being told.
RUN_DIR = "/tmp/dockvault-admin"
STATE_FILE = "state.json"
SERVING_FILE = "serving.json"
REQUEST_PATTERN = re.compile(r"request-([0-9a-f]{32})\.json")
PARTIAL_PREFIX = ".partial-"

START, STOP = "start", "stop"
OFF, STARTING, RUNNING = "off", "starting", "running"

# Why the administration's process stops: asked by the server's operator, its time was up, or anything else (the
# launcher stopping with the container, a process that never said it serves, the end of its input).
STOPPED, TIME_UP, EXITED = "stopped", "time_up", "exited"
STOP_REASONS = (STOPPED, TIME_UP, EXITED)

# What the launcher hands the administration's process, in its environment only (never an operator's setting).
RUN_ID_ENV = "VAULT_ADMIN_RUN_ID"
UNTIL_ENV = "VAULT_ADMIN_UNTIL"
RUN_DIR_ENV = "VAULT_ADMIN_RUN_DIR"
# The launcher's start, a random id: a run's record names the start it belongs to, so a later start knows a record
# another start left open. Set on every child the launcher starts, over whatever the environment held.
BOOT_ENV = "VAULT_SUPERVISOR_BOOT"

MAX_REQUEST_BYTES = 4096
# The most requests one pass takes.
REQUESTS_PER_PASS = 32
MAX_STATE_BYTES = 65536
ANSWERS_KEPT = 16
# How long a request waits for the launcher to take it: past this it is void, so a request the host command gave up on
# never starts anything later. The launcher looks at least once a second.
REQUEST_LIFETIME_SECONDS = 2.5
# How long the administration's process has to say it serves (it waits for the schema to be marked ready and reads the
# audit chain first), and, once asked to stop, how long it has before SIGTERM, and after SIGTERM before SIGKILL.
SERVE_WITHIN_SECONDS = 150.0
STOP_GRACE_SECONDS = 15.0
KILL_GRACE_SECONDS = 10.0
# How often the launcher asks the web process whether it serves, until it does.
READY_PROBE_SECONDS = 1.0
# A partial request older than this is left over from a host command that stopped while it wrote.
PARTIAL_LIFETIME_SECONDS = 30.0

# What an administration that is started takes: its process at rest, one password hash (its start and every sign-in
# make one: 64 MiB, app/core/hash_slots.py), and what an administrator does first. Measured: the Users and Activity
# pages take up to 14 MiB more, an export of 100,000 rows up to 32.
AT_REST_BYTES = 144 * 1024 * 1024
FIRST_USE_BYTES = 40 * 1024 * 1024
OPENING_BYTES = AT_REST_BYTES + 64 * 1024 * 1024 + FIRST_USE_BYTES

STARTING_SENTENCE = ("The vault is still starting, so the administration cannot be started yet: start it again once "
                     "the vault answers. Nothing was started.")
CLOSING_SENTENCE = ("The administration is closing: start it again in a moment, once it has closed. Nothing was "
                    "started.")


def iso(epoch) -> Optional[str]:
    """``epoch`` (seconds) as ISO-8601 UTC with a Z, to the second; None for None."""
    if epoch is None:
        return None
    return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def env_value(environ, name: str, default: str = "") -> str:
    """``name`` from ``environ`` as the settings read it: any case of the name, the exact one first."""
    if name in environ:
        return str(environ[name])
    lowered = name.lower()
    for key, value in environ.items():
        if key.lower() == lowered:
            return str(value)
    return default


def on_demand(environ) -> bool:
    """Whether ``environ`` says to serve the administration on demand only (ADMIN_SURFACE)."""
    return env_value(environ, "ADMIN_SURFACE", "combined").strip().lower() == "on_demand"


def ceiling_minutes(environ) -> int:
    """The longest a run may last, in minutes: ADMIN_ON_DEMAND_MAX_MINUTES within 1 to 120 (the start refuses any other
    value; a value that does not read counts as the default here)."""
    try:
        value = int(env_value(environ, "ADMIN_ON_DEMAND_MAX_MINUTES", "120").strip())
    except ValueError:
        value = 120
    return value if 1 <= value <= 120 else 120


# --- the run directory -------------------------------------------------------------------------------------------

def _owner_problem(st) -> Optional[str]:
    getuid = getattr(os, "getuid", None)
    if getuid is None:
        return None                                   # no owners to compare where the platform has none
    uid = getuid()
    if st.st_uid != uid and uid != 0:
        return "it belongs to another user"
    if stat.S_IMODE(st.st_mode) & 0o077:
        return "others may enter it"
    return None


def run_dir_problem(path: str = None) -> Optional[str]:
    """Why ``path`` is no run directory to trust, or None: it must be a real directory (never a link), of this user
    (root may use the launcher's), that nobody else may enter."""
    path = path or RUN_DIR
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "there is none"
    except OSError as exc:
        return f"it cannot be read ({type(exc).__name__})"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return "it is not a directory"
    return _owner_problem(st)


def prepare_run_dir(path: str = None) -> Optional[str]:
    """Make the run directory afresh, for the launcher's start: whatever was there is removed (a run never outlives the
    launcher's start that ran it), then a directory only this user may enter is made and checked. Returns why it could
    not be, or None."""
    path = path or RUN_DIR
    try:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                shutil.rmtree(path)
            else:
                os.unlink(path)
        os.mkdir(path, 0o700)
        if hasattr(os, "chmod"):
            os.chmod(path, 0o700)
    except OSError as exc:
        return f"the run directory could not be made ({type(exc).__name__})"
    problem = run_dir_problem(path)
    return f"the run directory is not safe to use: {problem}" if problem else None


def write_whole(path: str, obj, *, owner_of: str = None) -> bool:
    """Write ``obj`` as JSON to ``path`` whole: beside it first, then renamed over it, so a reader sees the old file or
    the new one, never a part. ``owner_of``: a directory whose owner the file is given when root writes it (the host
    command run as root writes for the launcher). Returns whether it was written."""
    folder, name = os.path.split(path)
    partial = os.path.join(folder, f"{PARTIAL_PREFIX}{name}.{secrets.token_hex(6)}")
    try:
        fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.write(fd, json.dumps(obj, separators=(",", ":")).encode("utf-8"))
        finally:
            os.close(fd)
        geteuid = getattr(os, "geteuid", None)
        if owner_of and geteuid is not None and geteuid() == 0:
            st = os.lstat(owner_of)
            os.chown(partial, st.st_uid, st.st_gid)
        for attempt in range(20):
            try:
                os.replace(partial, path)
                return True
            except PermissionError:
                # Windows refuses to rename over a file a reader has open for a moment: try again shortly.
                if attempt == 19:
                    raise
                time.sleep(0.01)
    except OSError:
        try:
            os.unlink(partial)
        except OSError:
            pass
    return False


def read_small(path: str, limit: int) -> Optional[bytes]:
    """The bytes of the regular file at ``path``, at most ``limit``; None for anything else (no file, a link, a
    directory, a FIFO or a socket, a file larger than that, one that cannot be read). Opened without blocking and
    without following a link, and judged by what was opened (fstat), so an entry swapped for a FIFO after a look at it
    never holds the reader."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_BINARY", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        data = os.read(fd, limit + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    return data if len(data) <= limit else None


def read_json(path: str, limit: int) -> Optional[dict]:
    raw = read_small(path, limit)
    if raw is None:
        return None
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def read_state(run_dir: str = None) -> Optional[dict]:
    """The launcher's state, or None when there is none to read (no launcher, or not yet)."""
    run_dir = run_dir or RUN_DIR
    if run_dir_problem(run_dir):
        return None
    state = read_json(os.path.join(run_dir, STATE_FILE), MAX_STATE_BYTES)
    if state is None or not isinstance(state.get("boot"), str) or not isinstance(state.get("admin"), dict):
        return None
    return state


def launcher_alive(state: Optional[dict]) -> bool:
    """Whether the launcher that wrote ``state`` still runs (always so where processes cannot be asked)."""
    if not state:
        return False
    pid = state.get("supervisor")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if os.name != "posix":
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def admin_view(state: Optional[dict], now: float = None) -> dict:
    """What a state says of the administration: ``{"running", "starting", "until", "stopping", "run"}``. A run whose
    end has passed is not running, whatever the state says."""
    now = time.time() if now is None else now
    admin = (state or {}).get("admin") or {}
    word = admin.get("state")
    until = admin.get("until")
    ends = _epoch_of(until)
    live = word in (STARTING, RUNNING) and ends is not None and ends > now
    return {"running": bool(live and word == RUNNING), "starting": bool(live and word == STARTING),
            "until": until if live else None, "stopping": bool(live and admin.get("stopping")),
            "run": admin.get("run") if live else None}


def health_word(run_dir: str = None, now: float = None) -> str:
    """What /health says of the administration on demand: ``running`` or ``off``. Read from the launcher's state, no
    database. Never raises."""
    try:
        return RUNNING if admin_view(read_state(run_dir), now)["running"] else OFF
    except Exception:  # noqa: BLE001 -- the health answer never fails on it
        return OFF


def _epoch_of(text) -> Optional[float]:
    if not isinstance(text, str):
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


# --- requests ---------------------------------------------------------------------------------------------------

def new_request(action: str, *, minutes: int = None, now: float = None) -> dict:
    now = time.time() if now is None else now
    request = {"v": 1, "id": secrets.token_hex(16), "action": action,
               "not_after": round(now + REQUEST_LIFETIME_SECONDS, 3)}
    if minutes is not None:
        request["minutes"] = minutes
    return request


def write_request(request: dict, run_dir: str = None) -> bool:
    run_dir = run_dir or RUN_DIR
    return write_whole(os.path.join(run_dir, f"request-{request['id']}.json"), request, owner_of=run_dir)


def withdraw_request(request: dict, run_dir: str = None) -> None:
    """Remove a request the launcher has not taken (best effort: it is void past its time anyway)."""
    try:
        os.unlink(os.path.join(run_dir or RUN_DIR, f"request-{request['id']}.json"))
    except OSError:
        pass


def parse_request(raw: Optional[bytes], *, ceiling: int) -> Tuple[Optional[dict], Optional[str], Optional[str]]:
    """``(request, why not, its id)``: the request in ``raw``, or None with the reason it is dropped (and the id when it
    could be read, so the asker can be answered)."""
    if raw is None:
        return None, "it could not be read, or is too large", None
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, "it is not JSON", None
    if not isinstance(value, dict):
        return None, "it is not a request", None
    rid = value.get("id")
    if not isinstance(rid, str) or not re.fullmatch(r"[0-9a-f]{32}", rid):
        return None, "it has no id", None
    if value.get("v") != 1:
        return None, "it is of another version", rid
    action = value.get("action")
    if action not in (START, STOP):
        return None, "it asks for nothing this launcher does", rid
    not_after = value.get("not_after")
    if isinstance(not_after, bool) or not isinstance(not_after, (int, float)):
        return None, "it has no time to be taken by", rid
    request = {"id": rid, "action": action, "not_after": float(not_after)}
    if action == START:
        minutes = value.get("minutes")
        if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= ceiling:
            return None, f"its minutes are not from 1 to {ceiling}", rid
        request["minutes"] = minutes
    return request, None, rid


def answer_of(state: Optional[dict], request_id: str) -> Optional[dict]:
    for answer in (state or {}).get("answers") or ():
        if isinstance(answer, dict) and answer.get("id") == request_id:
            return answer
    return None


# --- the administration's process -------------------------------------------------------------------------------

def write_serving(run_id: str, run_dir: str = None) -> bool:
    """Said by the administration's process once its port is bound: the run it serves."""
    return write_whole(os.path.join(run_dir or RUN_DIR, SERVING_FILE), {"run": run_id, "pid": os.getpid()})


def serving_run(run_dir: str = None) -> Optional[str]:
    found = read_json(os.path.join(run_dir or RUN_DIR, SERVING_FILE), MAX_REQUEST_BYTES)
    run = (found or {}).get("run")
    return run if isinstance(run, str) else None


def stop_line(reason: str) -> str:
    return f"stop {reason}\n"


def stop_reason_of(line) -> Optional[str]:
    """The reason a line of the launcher's asks the process to stop for, or None for a line that asks nothing."""
    parts = str(line or "").split()
    if len(parts) == 2 and parts[0] == "stop" and parts[1] in STOP_REASONS:
        return parts[1]
    return None


# --- the launcher -----------------------------------------------------------------------------------------------

def _say(line: str) -> None:
    try:
        print(f"[run_combined] {line}", flush=True)
    except Exception:  # noqa: BLE001 -- a console that cannot take it loses the line
        pass


class Supervisor:
    """The launcher's side: one administration process at a time, its run and its stop, and the answers.

    ``spawn(env)`` starts the administration's process with ``env`` added to the launcher's environment and returns
    it (Popen-like: ``poll``, ``terminate``, ``kill``, ``stdin``, ``pid``). ``ready()`` says whether the web process
    serves yet (the schema is marked ready once it does). ``now`` is the wall clock (a run's end), ``mono`` the
    monotonic one (the graces). Call ``tick`` at least once a second; it never raises."""

    def __init__(self, run_dir: str, *, ceiling: int, port: int, boot: str, spawn: Callable[[dict], object],
                 ready: Callable[[], bool], now: Callable[[], float] = time.time,
                 mono: Callable[[], float] = time.monotonic, say: Callable[[str], None] = _say):
        self.run_dir, self.ceiling, self.port, self.boot = run_dir, ceiling, port, boot
        self._spawn, self._ready, self._now, self._mono, self._say = spawn, ready, now, mono, say
        self.user_ready = False
        self.child = None
        self.run: Optional[dict] = None
        self.serving = False
        self.stopping: Optional[list] = None     # [reason, when the step began (mono), "asked" | "terminated" | "killed"]
        self.answers: List[dict] = []
        # How the last run ended: its id, its exit status, and whether it ever served (a start that died at once).
        self.last: Optional[dict] = None
        # The names under a request's name that are no request file, said once each.
        self._said_about: set = set()
        self._last_probe: Optional[float] = None
        self._written: Optional[dict] = None

    # the pass

    def tick(self) -> None:
        for step in (self._probe, self._watch, self._take_requests, self._write_state):
            try:
                step()
            except Exception as exc:  # noqa: BLE001 -- nothing here may stop the launcher
                self._say(f"the administration on demand: a step failed ({type(exc).__name__})")

    def note_ready(self) -> None:
        self.user_ready = True

    def _probe(self) -> None:
        if self.user_ready:
            return
        mono = self._mono()
        if self._last_probe is not None and mono - self._last_probe < READY_PROBE_SECONDS:
            return
        self._last_probe = mono
        if self._ready():
            self.user_ready = True

    def _watch(self) -> None:
        child = self.child
        if child is None:
            return
        code = child.poll()
        if code is not None:
            # Kept in the state: a start whose process exited before it served is told so (the host command reads it).
            served = self.serving or serving_run(self.run_dir) == self.run["id"]
            self.last = {"run": self.run["id"], "code": code, "served": bool(served)}
            if self.stopping is None:
                self._say(f"admin exited with code {code}; the administration is off and is not started again")
            else:
                self._say(f"admin exited with code {code}; the administration is off")
            self._clear()
            return
        if not self.serving and serving_run(self.run_dir) == self.run["id"]:
            self.serving = True
            self._say(f"the administration serves on port {self.port} until {iso(self.run['until'])}")
        mono = self._mono()
        if self.stopping is None:
            if self._now() >= self.run["until"]:
                self._stop(TIME_UP)
            elif not self.serving and mono - self.run["began"] >= SERVE_WITHIN_SECONDS:
                self._say("the administration did not say it serves in time; it is stopped")
                self._stop(EXITED)
            return
        reason, since, step = self.stopping
        if step == "asked" and mono - since >= STOP_GRACE_SECONDS:
            self._terminate()
            self.stopping = [reason, mono, "terminated"]
        elif step == "terminated" and mono - since >= KILL_GRACE_SECONDS:
            self._kill()
            self.stopping = [reason, mono, "killed"]

    def _terminate(self) -> None:
        try:
            self.child.terminate()
        except Exception:  # noqa: BLE001 -- it has gone already
            pass

    def _kill(self) -> None:
        try:
            self.child.kill()
        except Exception:  # noqa: BLE001 -- it has gone already
            pass

    def _stop(self, reason: str) -> None:
        """Ask the process to stop for ``reason`` on its input, then close the input: SIGTERM follows after a grace,
        SIGKILL after another."""
        self.stopping = [reason, self._mono(), "asked"]
        stdin = getattr(self.child, "stdin", None)
        try:
            stdin.write(stop_line(reason))
            stdin.flush()
        except Exception:  # noqa: BLE001 -- no input to write to: SIGTERM at once
            self._terminate()
            self.stopping = [reason, self._mono(), "terminated"]
        try:
            stdin.close()
        except Exception:  # noqa: BLE001
            pass

    def _clear(self) -> None:
        self.child, self.run, self.serving, self.stopping = None, None, False, None
        try:
            os.unlink(os.path.join(self.run_dir, SERVING_FILE))
        except OSError:
            pass

    def shutdown(self) -> Optional[object]:
        """The launcher is stopping: SIGTERM to the process (it closes its run as it exits). Returns it, for the
        launcher to wait for and kill with the others."""
        child = self.child
        if child is not None and child.poll() is None:
            self._terminate()
        return child

    # the requests

    def _take_requests(self) -> None:
        try:
            names = sorted(os.listdir(self.run_dir))
        except OSError:
            return
        now = self._now()
        taken = 0
        for name in names:
            path = os.path.join(self.run_dir, name)
            if name.startswith(PARTIAL_PREFIX):
                self._drop_if_old(path, now)
                continue
            if not REQUEST_PATTERN.fullmatch(name) or taken >= REQUESTS_PER_PASS:
                continue
            if not self._is_a_request_file(name, path):
                continue                                  # never counted against the pass
            taken += 1
            raw = read_small(path, MAX_REQUEST_BYTES)
            try:
                os.unlink(path)
            except OSError:
                pass
            request, why, rid = parse_request(raw, ceiling=self.ceiling)
            if request is None:
                self._say(f"a request for the administration was dropped: {why}")
                if rid is not None:
                    self._answer({"id": rid, "ok": False, "code": "unread", "error": f"The request was dropped: {why}."})
                continue
            self._answer(self._handle(request, now))

    def _is_a_request_file(self, name: str, path: str) -> bool:
        """Whether the entry under a request's name is a regular file (read then, without blocking: read_small).
        Anything else is removed where that is safe (an empty directory, a FIFO, a socket or a link, all in this
        directory) or left, and said once."""
        try:
            st = os.lstat(path)
        except OSError:
            return False
        if stat.S_ISREG(st.st_mode):
            return True
        try:
            if stat.S_ISDIR(st.st_mode):
                os.rmdir(path)                            # only when empty
            else:
                os.unlink(path)                           # the entry itself, never what a link names
            removed = True
        except OSError:
            removed = False
        if name not in self._said_about:
            self._said_about.add(name)
            self._say(f"an entry under a request's name that is no file was {'removed' if removed else 'left'}")
        return False

    def _drop_if_old(self, path: str, now: float) -> None:
        try:
            if now - os.lstat(path).st_mtime > PARTIAL_LIFETIME_SECONDS:
                os.unlink(path)
        except OSError:
            pass

    def _answer(self, answer: dict) -> None:
        self.answers = (self.answers + [answer])[-ANSWERS_KEPT:]

    def _handle(self, request: dict, now: float) -> dict:
        rid = request["id"]
        if request["not_after"] < now:
            return {"id": rid, "ok": False, "code": "late", "error": "The request came too late to be taken."}
        if request["action"] == STOP:
            if self.child is not None and self.stopping is None:
                self._stop(STOPPED)
            return {"id": rid, "ok": True}
        if self.child is not None:
            if self.stopping is not None:
                return {"id": rid, "ok": False, "code": "closing", "error": CLOSING_SENTENCE}
            return {"id": rid, "ok": True, "already_running": True}
        if not self.user_ready:
            return {"id": rid, "ok": False, "code": "starting", "error": STARTING_SENTENCE}
        run_id = secrets.token_hex(16)
        until = int(now) + request["minutes"] * 60
        env = {RUN_ID_ENV: run_id, UNTIL_ENV: str(until), RUN_DIR_ENV: self.run_dir, BOOT_ENV: self.boot,
               # The administration reads the socket's peer alone: a proxy hop's X-Forwarded-For never stands in
               # for it there.
               "TRUSTED_PROXIES": "", "TRUST_ALL_PROXIES": "false"}
        try:
            os.unlink(os.path.join(self.run_dir, SERVING_FILE))
        except OSError:
            pass
        try:
            child = self._spawn(env)
        except Exception as exc:  # noqa: BLE001
            self._say(f"the administration could not be started ({type(exc).__name__})")
            return {"id": rid, "ok": False, "code": "spawn",
                    "error": f"The administration could not be started ({type(exc).__name__}). Nothing was started."}
        self.child = child
        self.run = {"id": run_id, "until": until, "began": self._mono()}
        self.serving, self.stopping = False, None
        self._say(f"the administration is starting on demand for {request['minutes']} minute(s), until {iso(until)}")
        return {"id": rid, "ok": True, "started": True, "run": run_id}

    # the state

    def state(self) -> dict:
        admin = {"state": OFF, "run": None, "until": None, "port": self.port, "stopping": False, "pid": None}
        if self.child is not None and self.run is not None:
            admin.update(state=RUNNING if self.serving else STARTING, run=self.run["id"], until=iso(self.run["until"]),
                         stopping=self.stopping is not None, pid=getattr(self.child, "pid", None))
        return {"v": 1, "boot": self.boot, "supervisor": os.getpid(), "user_ready": self.user_ready,
                "admin": admin, "last": dict(self.last) if self.last else None, "answers": list(self.answers)}

    def _write_state(self) -> None:
        state = self.state()
        if state == self._written:
            return
        if write_whole(os.path.join(self.run_dir, STATE_FILE), state):
            self._written = state
