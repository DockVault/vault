"""The administration on demand: the host command asks, the vault's launcher runs it (app/core/admin_on_demand.py).

Offline, on every platform: the run directory, the requests and the launcher's state; the launcher's supervisor on a
clock of the test's own with stand-in children (one that crashes, one that never says it serves, one that ignores
SIGTERM); run_combined.py's part; the host command's actions, their answers and their refusals (one JSON line, exit 2),
and that they answer before the web app is loaded. Real stand-in processes run too; the one that needs SIGTERM to be
ignorable needs POSIX (Windows ends a process at once). A real container with its port published is the real-Docker
lane's.
"""
import io
import json
import os
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import admin_on_demand as aod  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import run_combined  # noqa: E402


class _Clock:
    def __init__(self, at=1_800_000_000.0):
        self.now = at

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class _Input:
    def __init__(self):
        self.lines, self.closed = [], False

    def write(self, text):
        if self.closed:
            raise ValueError("closed")
        self.lines.append(text)

    def flush(self):
        pass

    def close(self):
        self.closed = True


class _Child:
    """A stand-in for the administration's process. ``ignores_sigterm``: only SIGKILL ends it. ``crashes_at``: it exits
    on its own then. ``serves``: it says it serves (writes the serving file) at once. A stop line ends it."""

    def __init__(self, clock, env, run_dir, *, serves=True, ignores_sigterm=False, crashes_at=None,
                 exits_on_stop=True):
        self.clock, self.env, self.run_dir = clock, env, run_dir
        self.ignores_sigterm, self.crashes_at, self.exits_on_stop = ignores_sigterm, crashes_at, exits_on_stop
        self.stdin = _Input()
        self.pid = 4242
        self.returncode = None
        self.signals = []
        if serves:
            aod.write_serving(env[aod.RUN_ID_ENV], run_dir)

    def poll(self):
        if self.returncode is None:
            if self.crashes_at is not None and self.clock.now >= self.crashes_at:
                self.returncode = 1
            elif self.exits_on_stop and self.stdin.lines:
                self.returncode = 0
        return self.returncode

    def terminate(self):
        self.signals.append("terminate")
        if not self.ignores_sigterm and self.returncode is None:
            self.returncode = -15

    def kill(self):
        self.signals.append("kill")
        if self.returncode is None:
            self.returncode = -9


@pytest.fixture
def run_dir(tmp_path):
    path = str(tmp_path / "admin-run")
    assert aod.prepare_run_dir(path) is None
    return path


@pytest.fixture
def launcher(run_dir):
    """A supervisor on the test's clock whose children are stand-ins made by ``make`` (set per test)."""
    clock = _Clock()
    spawned, said = [], []
    box = SimpleNamespace(make=lambda env: _Child(clock, env, run_dir), ready=True)

    def spawn(env):
        child = box.make(env)
        spawned.append(child)
        return child

    sup = aod.Supervisor(run_dir, ceiling=120, port=8001, boot="b" * 32, spawn=spawn, ready=lambda: box.ready,
                         now=clock, mono=clock, say=said.append)
    box.sup, box.clock, box.spawned, box.said, box.run_dir = sup, clock, spawned, said, run_dir

    def ask(action, minutes=None, now=None):
        request = aod.new_request(action, minutes=minutes, now=clock.now if now is None else now)
        assert aod.write_request(request, run_dir)
        sup.tick()
        return aod.answer_of(aod.read_state(run_dir), request["id"])

    box.ask = ask
    return box


def _view(box):
    return aod.admin_view(aod.read_state(box.run_dir), box.clock.now)


# --- the run directory, the requests, the state ---------------------------------------------------------------

def test_the_run_directory_is_made_afresh_and_only_its_user_may_enter_it(tmp_path):
    path = tmp_path / "admin-run"
    path.mkdir()
    (path / "state.json").write_text('{"boot": "old", "admin": {"state": "running"}}', encoding="utf-8")
    (path / "nested").mkdir()
    assert aod.prepare_run_dir(str(path)) is None
    assert os.listdir(path) == [], "whatever an earlier start left is gone"
    assert aod.run_dir_problem(str(path)) is None
    assert aod.run_dir_problem(str(tmp_path / "missing")) == "there is none"
    if os.name == "posix":
        import stat
        assert stat.S_IMODE(os.lstat(path).st_mode) == 0o700
        os.chmod(path, 0o755)
        assert aod.run_dir_problem(str(path)) == "others may enter it"


@pytest.mark.skipif(os.name != "posix", reason="a link to a directory needs POSIX (Windows asks for a privilege)")
def test_a_link_is_never_taken_for_the_run_directory(tmp_path):
    real = tmp_path / "elsewhere"
    real.mkdir(mode=0o700)
    link = tmp_path / "admin-run"
    link.symlink_to(real, target_is_directory=True)
    assert aod.run_dir_problem(str(link)) == "it is not a directory"
    (real / "keep").write_text("x", encoding="utf-8")
    assert aod.prepare_run_dir(str(link)) is None
    assert (real / "keep").exists(), "the link is removed, never what it points at"
    assert not link.is_symlink() and link.is_dir()


@pytest.mark.parametrize("raw, why", [
    (None, "it could not be read, or is too large"),
    (b"\xff\xfe", "it is not JSON"),
    (b"[1, 2]", "it is not a request"),
    (b'{"id": "nope"}', "it has no id"),
    (json.dumps({"v": 2, "id": "a" * 32}).encode(), "it is of another version"),
    (json.dumps({"v": 1, "id": "a" * 32, "action": "restart", "not_after": 1}).encode(), "asks for nothing"),
    (json.dumps({"v": 1, "id": "a" * 32, "action": "stop"}).encode(), "no time to be taken by"),
    (json.dumps({"v": 1, "id": "a" * 32, "action": "start", "not_after": 1, "minutes": 0}).encode(), "from 1 to 120"),
    (json.dumps({"v": 1, "id": "a" * 32, "action": "start", "not_after": 1, "minutes": 121}).encode(), "from 1 to 120"),
    (json.dumps({"v": 1, "id": "a" * 32, "action": "start", "not_after": 1, "minutes": True}).encode(), "from 1 to 120"),
    (json.dumps({"v": 1, "id": "a" * 32, "action": "start", "not_after": 1, "minutes": "5"}).encode(), "from 1 to 120"),
])
def test_a_request_that_does_not_read_is_dropped_with_its_reason(raw, why):
    request, said, _rid = aod.parse_request(raw, ceiling=120)
    assert request is None and why in said


def test_a_request_reads_back_as_written():
    request = aod.new_request(aod.START, minutes=30, now=100.0)
    assert request["not_after"] == 100.0 + aod.REQUEST_LIFETIME_SECONDS
    parsed, why, rid = aod.parse_request(json.dumps(request).encode(), ceiling=120)
    assert why is None and rid == request["id"]
    assert parsed == {"id": request["id"], "action": "start", "not_after": request["not_after"], "minutes": 30}
    assert aod.parse_request(json.dumps(request).encode(), ceiling=20)[0] is None, "the launcher's own ceiling holds"


def test_the_until_is_iso_utc_with_a_z():
    assert aod.iso(0) == "1970-01-01T00:00:00Z" and aod.iso(None) is None


# --- the supervisor ---------------------------------------------------------------------------------------------

def test_a_start_runs_one_process_for_the_time_asked_with_the_runs_markers(launcher):
    answer = launcher.ask(aod.START, minutes=30)
    assert answer["ok"] and answer.get("started")
    (child,) = launcher.spawned
    env = child.env
    assert len(env[aod.RUN_ID_ENV]) == 32 and env[aod.BOOT_ENV] == "b" * 32 and env[aod.RUN_DIR_ENV] == launcher.run_dir
    assert int(env[aod.UNTIL_ENV]) == int(launcher.clock.now) + 30 * 60
    assert env["TRUSTED_PROXIES"] == "" and env["TRUST_ALL_PROXIES"] == "false", "the socket's peer alone"
    launcher.sup.tick()                                    # it said it serves
    view = _view(launcher)
    assert view["running"] and not view["starting"] and view["until"] == aod.iso(int(env[aod.UNTIL_ENV]))
    assert aod.read_state(launcher.run_dir)["admin"]["port"] == 8001


def test_a_start_while_it_runs_answers_the_run_as_it_is_and_never_extends_it(launcher):
    launcher.ask(aod.START, minutes=10)
    launcher.sup.tick()
    before = _view(launcher)
    launcher.clock.advance(60)
    again = launcher.ask(aod.START, minutes=120)
    assert again["ok"] and again.get("already_running") and not again.get("started")
    assert len(launcher.spawned) == 1 and _view(launcher)["until"] == before["until"]


def test_a_start_is_refused_while_the_vault_is_still_starting(launcher):
    launcher.ready = False
    answer = launcher.ask(aod.START, minutes=5)
    assert answer["ok"] is False and answer["code"] == "starting" and launcher.spawned == []
    launcher.ready = True
    launcher.clock.advance(aod.READY_PROBE_SECONDS)
    assert launcher.ask(aod.START, minutes=5)["ok"]


def test_a_late_request_starts_nothing(launcher):
    answer = launcher.ask(aod.START, minutes=5, now=launcher.clock.now - 10)
    assert answer["ok"] is False and answer["code"] == "late" and launcher.spawned == []


def test_its_time_up_stops_it_then_sigterm_then_sigkill(launcher):
    launcher.make = lambda env: _Child(launcher.clock, env, launcher.run_dir, ignores_sigterm=True,
                                       exits_on_stop=False)
    launcher.ask(aod.START, minutes=1)
    (child,) = launcher.spawned
    launcher.sup.tick()
    launcher.clock.advance(60)
    launcher.sup.tick()
    assert child.stdin.lines == ["stop time_up\n"] and child.stdin.closed and child.signals == []
    launcher.clock.advance(aod.STOP_GRACE_SECONDS)
    launcher.sup.tick()
    assert child.signals == ["terminate"] and child.poll() is None, "it ignores SIGTERM"
    assert _view(launcher)["running"] is False, "past its end it is not said to run"
    launcher.clock.advance(aod.KILL_GRACE_SECONDS)
    launcher.sup.tick()
    assert child.signals == ["terminate", "kill"]
    launcher.sup.tick()
    assert aod.read_state(launcher.run_dir)["admin"]["state"] == aod.OFF


def test_a_stop_asks_it_to_stop_for_the_operator_and_it_is_off_once_it_exits(launcher):
    launcher.ask(aod.START, minutes=30)
    launcher.sup.tick()
    (child,) = launcher.spawned
    assert launcher.ask(aod.STOP)["ok"]
    assert child.stdin.lines == ["stop stopped\n"]
    launcher.sup.tick()
    assert aod.read_state(launcher.run_dir)["admin"]["state"] == aod.OFF
    assert not os.path.exists(os.path.join(launcher.run_dir, aod.SERVING_FILE))


def test_a_stop_while_it_is_off_changes_nothing(launcher):
    answer = launcher.ask(aod.STOP)
    assert answer == {"id": answer["id"], "ok": True} and launcher.spawned == []


def test_a_process_that_crashes_is_not_started_again(launcher):
    launcher.make = lambda env: _Child(launcher.clock, env, launcher.run_dir, crashes_at=launcher.clock.now + 5)
    launcher.ask(aod.START, minutes=30)
    launcher.clock.advance(5)
    for _ in range(5):
        launcher.sup.tick()
        launcher.clock.advance(1)
    assert len(launcher.spawned) == 1 and aod.read_state(launcher.run_dir)["admin"]["state"] == aod.OFF
    assert any("is not started again" in line for line in launcher.said)


def test_a_process_that_never_says_it_serves_is_stopped(launcher):
    launcher.make = lambda env: _Child(launcher.clock, env, launcher.run_dir, serves=False)
    launcher.ask(aod.START, minutes=30)
    (child,) = launcher.spawned
    launcher.sup.tick()
    assert _view(launcher)["starting"] and not _view(launcher)["running"]
    launcher.clock.advance(aod.SERVE_WITHIN_SECONDS)
    launcher.sup.tick()
    assert child.stdin.lines == ["stop exited\n"]
    launcher.sup.tick()
    assert aod.read_state(launcher.run_dir)["admin"]["state"] == aod.OFF


def test_a_start_while_it_closes_is_refused(launcher):
    launcher.make = lambda env: _Child(launcher.clock, env, launcher.run_dir, exits_on_stop=False)
    launcher.ask(aod.START, minutes=30)
    launcher.ask(aod.STOP)
    answer = launcher.ask(aod.START, minutes=30)
    assert answer["ok"] is False and answer["code"] == "closing" and len(launcher.spawned) == 1


def test_nothing_a_request_holds_raises_into_the_launcher(launcher):
    junk = {f"request-{'1' * 32}.json": b"\x00" * 10, f"request-{'2' * 32}.json": b"{" * 5000,
            f"request-{'3' * 32}.json": json.dumps({"v": 1, "id": "3" * 32, "action": "start", "not_after": 1e12,
                                                    "minutes": 10 ** 30}).encode()}
    for name, raw in junk.items():
        Path(launcher.run_dir, name).write_bytes(raw)
    os.mkdir(os.path.join(launcher.run_dir, f"request-{'4' * 32}.json"))       # not a file at all

    def broken(env):
        raise OSError("no such interpreter")
    launcher.make = broken
    launcher.sup.tick()
    answer = launcher.ask(aod.START, minutes=5)
    assert answer["ok"] is False and answer["code"] == "spawn"
    assert launcher.sup.child is None
    state = aod.read_state(launcher.run_dir)
    assert aod.answer_of(state, "3" * 32)["code"] == "unread"


def test_a_step_that_raises_never_stops_the_launcher_and_it_goes_on_answering(launcher):
    """Every step of the pass is guarded: a probe of the web process that raises, a child whose poll raises."""
    def probe():
        raise RuntimeError("the probe broke")
    launcher.sup._ready = probe
    launcher.sup.user_ready = False
    launcher.sup.tick()                                     # raises nothing
    assert any("a step failed (RuntimeError)" in line for line in launcher.said)
    launcher.sup.user_ready = True
    answer = launcher.ask(aod.START, minutes=5)
    assert answer["ok"]

    def broken_poll():
        raise OSError("no such process")
    launcher.spawned[0].poll = broken_poll
    launcher.sup.tick()
    assert aod.answer_of(aod.read_state(launcher.run_dir), answer["id"]) is not None, "the state is still written"
    assert launcher.ask(aod.STOP)["ok"], "and requests still answered"


def test_entries_under_a_requests_name_that_are_no_file_never_keep_a_request_from_being_taken(launcher):
    """A same-user writer planting 32 directories that sort before every request: none counts against the pass, the
    empty ones go, one that cannot go is left, and each is said once, not at every pass."""
    for i in range(32):
        os.mkdir(os.path.join(launcher.run_dir, f"request-{i:032x}.json"))
    full = os.path.join(launcher.run_dir, f"request-{99:032x}.json")
    os.mkdir(full)
    Path(full, "inside").write_text("x", encoding="utf-8")
    answer = launcher.ask(aod.START, minutes=5)
    assert answer is not None and answer["ok"], "the real request was taken in the same pass"
    left = [n for n in os.listdir(launcher.run_dir) if n.startswith("request-")]
    assert left == [f"request-{99:032x}.json"], left
    launcher.sup.tick()
    launcher.sup.tick()
    said = [line for line in launcher.said if "no file" in line]
    assert len(said) == 33, "each name said once"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="a FIFO needs POSIX")
def test_a_fifo_under_a_requests_name_is_never_opened_blocking(launcher):
    fifo = os.path.join(launcher.run_dir, f"request-{0:032x}.json")
    os.mkfifo(fifo, 0o600)
    assert aod.read_small(fifo, aod.MAX_REQUEST_BYTES) is None, "opened without blocking, refused as no file"
    done = threading.Event()
    box = {}

    def tick():
        box["answer"] = launcher.ask(aod.START, minutes=5)
        done.set()
    threading.Thread(target=tick, daemon=True).start()
    assert done.wait(10), "the launcher's pass was held by a FIFO"
    assert box["answer"]["ok"] and not os.path.exists(fifo)


def test_the_reader_judges_what_it_opened_not_what_it_looked_at(tmp_path):
    """A directory and a file larger than the limit are refused by what the open gave (fstat)."""
    assert aod.read_small(str(tmp_path), aod.MAX_REQUEST_BYTES) is None
    big = tmp_path / "big.json"
    big.write_bytes(b"x" * (aod.MAX_REQUEST_BYTES + 1))
    assert aod.read_small(str(big), aod.MAX_REQUEST_BYTES) is None
    small = tmp_path / "small.json"
    small.write_bytes(b"{}")
    assert aod.read_small(str(small), aod.MAX_REQUEST_BYTES) == b"{}"
    source = Path(ROOT, "app", "core", "admin_on_demand.py").read_text(encoding="utf-8")
    reader = source[source.index("def read_small"):source.index("def read_json")]
    # Where nothing but a regular file can be opened (Windows), what was opened is judged too (the FIFO test, POSIX).
    assert "O_NONBLOCK" in reader and "os.fstat(fd)" in reader and "os.lstat" not in reader
    assert "not stat.S_ISREG(st.st_mode)" in reader


def test_a_partial_request_left_by_a_host_command_that_stopped_is_cleared(launcher):
    partial = Path(launcher.run_dir, aod.PARTIAL_PREFIX + "request-x.json.abc")
    partial.write_text("{", encoding="utf-8")
    old = time.time() - 2 * aod.PARTIAL_LIFETIME_SECONDS
    os.utime(partial, (old, old))
    launcher.clock.now = time.time()
    launcher.sup.tick()
    assert not partial.exists()


def test_the_health_word_reads_the_state_and_the_end(launcher):
    assert aod.health_word(launcher.run_dir, launcher.clock.now) == aod.OFF
    launcher.ask(aod.START, minutes=2)
    assert aod.health_word(launcher.run_dir, launcher.clock.now) == aod.OFF, "starting is not running"
    launcher.sup.tick()
    assert aod.health_word(launcher.run_dir, launcher.clock.now) == aod.RUNNING
    assert aod.health_word(launcher.run_dir, launcher.clock.now + 121) == aod.OFF, "past its end"
    assert aod.health_word(str(Path(launcher.run_dir) / "missing")) == aod.OFF


# --- run_combined -------------------------------------------------------------------------------------------------

def test_the_launcher_makes_the_run_directory_only_on_demand(tmp_path, monkeypatch):
    path = str(tmp_path / "admin-run")
    monkeypatch.setattr(aod, "RUN_DIR", path)
    monkeypatch.setattr(run_combined, "_ADMIN", None)
    monkeypatch.setattr(run_combined, "_api_answers", lambda timeout=1.0: False)
    monkeypatch.setenv("ADMIN_SURFACE", "combined")
    assert run_combined.start_admin_on_demand("c" * 32) is None and not os.path.exists(path)
    monkeypatch.setenv("ADMIN_SURFACE", "On_Demand ")
    monkeypatch.setenv("ADMIN_API_PORT", "8011")
    monkeypatch.setenv("ADMIN_ON_DEMAND_MAX_MINUTES", "45")
    sup = run_combined.start_admin_on_demand("c" * 32)
    assert sup is run_combined._ADMIN and sup.port == 8011 and sup.ceiling == 45
    state = aod.read_state(path)
    assert state["boot"] == "c" * 32 and state["admin"]["state"] == aod.OFF and state["user_ready"] is False


def test_the_launchers_start_is_marked_for_every_child_over_what_the_environment_held(monkeypatch):
    monkeypatch.setenv(aod.BOOT_ENV, "forged")
    boot = run_combined.mark_boot()
    assert len(boot) == 32 and os.environ[aod.BOOT_ENV] == boot


def test_main_starts_the_supervisor_before_any_child_and_looks_after_it_in_its_loop():
    import inspect
    src = inspect.getsource(run_combined.main)
    assert src.index("mark_boot()") < src.index("start_admin_on_demand(boot)") < src.index("_spawn(")
    assert "admin.tick()" in src[src.index("while True:"):]


def test_stopping_the_container_stops_the_administration_with_the_rest(monkeypatch, launcher):
    launcher.make = lambda env: _Child(launcher.clock, env, launcher.run_dir, exits_on_stop=False)
    launcher.ask(aod.START, minutes=30)
    (child,) = launcher.spawned
    monkeypatch.setattr(run_combined, "_PROCS", [])
    monkeypatch.setattr(run_combined, "_ADMIN", launcher.sup)
    run_combined._terminate_all()
    assert child.signals[0] == "terminate" and child.poll() is not None


# --- real processes ---------------------------------------------------------------------------------------------

_STAND_IN = textwrap.dedent('''
    import json, os, signal, sys, time
    sys.path.insert(0, {root!r})
    from app.core import admin_on_demand as aod
    how = {how!r}
    if how == "ignores-sigterm" and hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    print("stand-in up", flush=True)
    if how == "crashes":
        sys.exit(7)
    if how != "never-serves":
        aod.write_serving(os.environ[aod.RUN_ID_ENV], os.environ[aod.RUN_DIR_ENV])
    for line in sys.stdin:
        reason = aod.stop_reason_of(line)
        print("asked to stop:", reason, flush=True)
        if how != "ignores-sigterm":
            sys.exit(0)
    while how == "ignores-sigterm":
        time.sleep(0.1)
''')


@pytest.fixture
def real(tmp_path, monkeypatch):
    """A supervisor that starts real stand-in processes through run_combined's own spawn."""
    run_dir = str(tmp_path / "admin-run")
    assert aod.prepare_run_dir(run_dir) is None
    lines = []
    monkeypatch.setattr(run_combined, "_sink_emit", lambda label, line: lines.append((label, line.rstrip())))
    monkeypatch.setattr(run_combined.sys, "stdout", io.StringIO())
    made = []

    def make(how):
        script = tmp_path / f"stand_in_{how.replace('-', '_')}.py"
        script.write_text(_STAND_IN.format(root=str(ROOT), how=how), encoding="utf-8")

        def spawn(env):
            child = run_combined._spawn_admin(env, target=str(script))
            made.append(child)
            return child
        return aod.Supervisor(run_dir, ceiling=120, port=8001, boot="d" * 32, spawn=spawn, ready=lambda: True,
                              say=lambda line: lines.append(("run_combined", line)))

    def until(sup, check, seconds=20.0):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            sup.tick()
            if check():
                return True
            time.sleep(0.05)
        return False

    yield SimpleNamespace(make=make, until=until, run_dir=run_dir, lines=lines, made=made)
    for child in made:
        if child.poll() is None:
            child.kill()
            child.wait(10)


def _ask(sup, run_dir, action, minutes=None):
    request = aod.new_request(action, minutes=minutes)
    aod.write_request(request, run_dir)
    sup.tick()
    return aod.answer_of(aod.read_state(run_dir), request["id"])


def test_a_real_process_serves_takes_its_stop_on_its_input_and_is_reaped(real):
    sup = real.make("serves")
    assert _ask(sup, real.run_dir, aod.START, minutes=5)["ok"]
    assert real.until(sup, lambda: aod.admin_view(aod.read_state(real.run_dir))["running"])
    assert _ask(sup, real.run_dir, aod.STOP)["ok"]
    assert real.until(sup, lambda: aod.read_state(real.run_dir)["admin"]["state"] == aod.OFF)
    (child,) = real.made
    assert child.returncode == 0, "it stopped on the line, not on a signal"
    assert ("admin", "asked to stop: stopped") in real.lines and ("admin", "stand-in up") in real.lines


def test_a_real_process_that_crashes_leaves_it_off_and_is_not_started_again(real):
    sup = real.make("crashes")
    assert _ask(sup, real.run_dir, aod.START, minutes=5)["ok"]
    assert real.until(sup, lambda: sup.child is None)
    for _ in range(5):
        sup.tick()
    assert len(real.made) == 1 and real.made[0].returncode == 7
    assert aod.read_state(real.run_dir)["admin"]["state"] == aod.OFF


@pytest.mark.skipif(os.name != "posix", reason="a process that ignores SIGTERM needs POSIX: Windows ends it at once")
def test_a_real_process_that_ignores_sigterm_is_killed_after_the_graces(real, monkeypatch):
    monkeypatch.setattr(aod, "STOP_GRACE_SECONDS", 0.5)
    monkeypatch.setattr(aod, "KILL_GRACE_SECONDS", 0.5)
    sup = real.make("ignores-sigterm")
    assert _ask(sup, real.run_dir, aod.START, minutes=5)["ok"]
    assert real.until(sup, lambda: aod.admin_view(aod.read_state(real.run_dir))["running"])
    _ask(sup, real.run_dir, aod.STOP)
    assert real.until(sup, lambda: sup.child is None, seconds=15)
    import signal
    assert real.made[0].returncode == -signal.SIGKILL


# --- the host command -------------------------------------------------------------------------------------------

# What status's database counts read as here (tests/test_host_accounts.py reads them from a database).
COUNTS = {"people": {"total": 3, "active": 2, "suspended": 1, "invited_pending": 1},
          "storage": {"used_bytes": 10, "limit_bytes": None}, "vaults": 2}


def _status(surface, admin_surface=None):
    """The whole status answer, with the counts above."""
    from app.core import data_requirements
    answer = {"ok": True, "surface": surface, "version": data_requirements.running_version() or None,
              "profile": "standard", **COUNTS}
    if admin_surface is not None:
        answer["admin_surface"] = admin_surface
    return answer


@pytest.fixture
def host(tmp_path, monkeypatch):
    """The host command's actions against a launcher running on a thread of its own, with stand-in children, and
    this container's settings as the test sets them."""
    run_dir = str(tmp_path / "admin-run")
    assert aod.prepare_run_dir(run_dir) is None
    monkeypatch.setattr(aod, "RUN_DIR", run_dir)
    from app.core import host_accounts
    monkeypatch.setattr(host_accounts, "counts_from_the_database", lambda: dict(COUNTS))
    from app.core import host_operator
    from app.core.config import Settings
    values = {"admin_surface": "on_demand", "admin_allowed_networks": "gateway", "admin_on_demand_max_minutes": 60}
    monkeypatch.setattr(host_operator, "_container_settings", lambda: Settings(**values))
    monkeypatch.setattr(host_operator, "_free_memory", lambda: None)       # not this host's own
    clock = _Clock(time.time())
    spawned = []
    box = SimpleNamespace(serves=True, crashes=False, exits_on_stop=True)

    def spawn(env):
        child = _Child(clock, env, run_dir, serves=box.serves, crashes_at=clock.now if box.crashes else None,
                       exits_on_stop=box.exits_on_stop)
        spawned.append(child)
        return child
    sup = aod.Supervisor(run_dir, ceiling=60, port=8001, boot="e" * 32, spawn=spawn, ready=lambda: True,
                         say=lambda line: None)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            clock.now = time.time()
            sup.tick()
            time.sleep(0.05)
    box.thread = None

    def start_launcher():
        box.thread = threading.Thread(target=loop, daemon=True)
        box.thread.start()
        deadline = time.monotonic() + 10
        while aod.read_state(run_dir) is None and time.monotonic() < deadline:     # its first pass is done
            time.sleep(0.01)

    def ask(*argv):
        args, refused = host_operator._parse(list(argv))
        if refused is not None:
            return refused
        return host_operator.before_the_app(args)

    box.values, box.sup, box.spawned, box.start_launcher, box.ask, box.run_dir = (values, sup, spawned,
                                                                                    start_launcher, ask, run_dir)
    box.host_operator = host_operator
    yield box
    stop.set()
    if box.thread is not None:
        box.thread.join(5)


# How long a start that is to answer running may wait for the stand-in to serve: it answers as soon as it serves (a
# few of the launcher's 50 ms passes), so this only lets a host as loaded as a full test run make those passes late.
# The tests that hold a start or a stop to its wait set SETTLE_SECONDS short and never serve or never close.
SERVES_WITHIN = 30.0


def test_a_start_answers_running_until_and_port_and_a_second_start_leaves_the_run_as_it_is(host, monkeypatch):
    monkeypatch.setattr(host.host_operator, "SETTLE_SECONDS", SERVES_WITHIN)
    host.start_launcher()
    asked = time.time()
    answer, code = host.ask("admin-surface", "start", "--minutes", "30")
    answered = time.time()
    assert code == 0 and answer["ok"] and answer["running"] and not answer["starting"] and answer["port"] == 8001
    until = answer["until"]
    # Thirty minutes from the launcher's pass that took the request, which was between the ask and the answer (to
    # the second, from the time the pass began, a moment before it read the request).
    assert until.endswith("Z") and asked + 1800 - 2 <= aod._epoch_of(until) <= answered + 1800, (
        asked, until, answered)
    again, code = host.ask("admin-surface", "start", "--minutes", "5")
    assert code == 0 and again["already_running"] and again["until"] == until and len(host.spawned) == 1
    status, code = host.ask("admin-surface", "status")
    assert code == 0 and status == {"ok": True, "running": True, "starting": False, "stopping": False, "until": until,
                                    "port": 8001}
    whole, code = host.ask("status")
    assert code == 0 and whole == _status("user", {"running": True, "starting": False, "stopping": False,
                                                   "until": until})
    stopped, code = host.ask("admin-surface", "stop")
    assert code == 0 and stopped["running"] is False and stopped["until"] is None
    assert host.spawned[0].stdin.lines == ["stop stopped\n"]


def test_a_start_answers_starting_when_it_does_not_serve_within_the_wait(host, monkeypatch):
    monkeypatch.setattr(host.host_operator, "SETTLE_SECONDS", 0.5)
    host.serves = False
    host.start_launcher()
    answer, code = host.ask("admin-surface", "start", "--minutes", "30")
    assert code == 0 and answer["running"] is False and answer["starting"] is True and answer["until"]
    # The general status says it is starting too, not that it is off.
    whole, code = host.ask("status")
    assert code == 0 and whole["admin_surface"] == {"running": False, "starting": True, "stopping": False,
                                                    "until": answer["until"]}


def test_a_start_whose_process_exits_before_it_serves_is_refused_with_its_exit_status(host, monkeypatch):
    # Refused as soon as the launcher records the exit, a pass or two after the start: the wait only lets a loaded
    # host make those passes late.
    monkeypatch.setattr(host.host_operator, "SETTLE_SECONDS", SERVES_WITHIN)
    host.serves, host.crashes = False, True
    host.start_launcher()
    answer, code = host.ask("admin-surface", "start", "--minutes", "30")
    assert code == 2 and answer["ok"] is False
    assert answer["error"] == host.host_operator.EXITED_AS_IT_STARTED.format(code=1)
    assert "exit status 1" in answer["error"] and "[admin]" in answer["error"]
    last = aod.read_state(host.run_dir)["last"]
    assert last["code"] == 1 and last["served"] is False


def test_a_process_that_served_and_then_exited_is_no_such_refusal_and_status_says_off(host, monkeypatch):
    monkeypatch.setattr(host.host_operator, "SETTLE_SECONDS", 0.5)
    host.serves, host.crashes = True, True                  # it says it serves, then exits at the launcher's next look
    # The start reads the launcher's state only once the launcher has recorded the run's exit (its next pass after
    # the one that started it): so the start's answer is given knowing that the process served and exited, however
    # late a loaded host makes that pass.
    real = host.host_operator._launcher_state

    def after_the_exit(run_dir=None):
        if host.spawned:
            deadline = time.monotonic() + SERVES_WITHIN
            while (aod.read_state(host.run_dir) or {}).get("last") is None and time.monotonic() < deadline:
                time.sleep(0.01)
        return real(run_dir)

    monkeypatch.setattr(host.host_operator, "_launcher_state", after_the_exit)
    host.start_launcher()
    answer, code = host.ask("admin-surface", "start", "--minutes", "30")
    assert code == 0 and answer["ok"] is True, answer
    assert aod.read_state(host.run_dir)["last"]["served"] is True
    status, code = host.ask("admin-surface", "status")
    assert code == 0 and status["running"] is False and status["starting"] is False and status["until"] is None


def test_a_stop_whose_process_is_still_closing_says_so(host, monkeypatch):
    host.exits_on_stop = False                              # it takes its time to close
    monkeypatch.setattr(host.host_operator, "SETTLE_SECONDS", SERVES_WITHIN)
    host.start_launcher()
    assert host.ask("admin-surface", "start", "--minutes", "30")[0]["running"]
    # The stop's wait is short: the stand-in never closes within it.
    monkeypatch.setattr(host.host_operator, "SETTLE_SECONDS", 0.5)
    stopped, code = host.ask("admin-surface", "stop")
    assert code == 0 and stopped["running"] is True and stopped["stopping"] is True
    status, _code = host.ask("admin-surface", "status")
    assert status["stopping"] is True
    whole, _code = host.ask("status")
    assert whole["admin_surface"]["stopping"] is True and whole["admin_surface"]["running"] is True


def test_a_stop_while_it_is_off_writes_no_request(host):
    host.sup.tick()                       # the launcher's state, and no pass after it: nothing would answer a request
    answer, code = host.ask("admin-surface", "stop")
    assert (answer, code) == ({"ok": True, "running": False, "starting": False, "stopping": False, "until": None,
                               "port": 8001}, 0)
    assert [n for n in os.listdir(host.run_dir) if n.startswith("request-")] == []


@pytest.mark.parametrize("argv, said", [
    (["admin-surface", "start"], "Name how long with --minutes N, from 1 to 60"),
    (["admin-surface", "start", "--minutes", "0"], "--minutes must be from 1 to 60"),
    (["admin-surface", "start", "--minutes", "61"], "--minutes must be from 1 to 60"),
    (["admin-surface"], "Name what to do"),
    (["admin-surface", "start", "--minutes", "abc"], "The arguments do not read"),
    (["admin-surface", "restart"], "The arguments do not read"),
    (["admin-surface", "stop", "--minutes", "5"], "--minutes goes with admin-surface start only"),
    (["admin-surface", "stop", "--anyway"], "--anyway does not go with admin-surface stop"),
    (["lookup", "stop"], "stop goes with admin-surface only"),
])
def test_what_cannot_be_done_is_refused_in_words_with_exit_2_and_nothing_started(host, argv, said):
    host.start_launcher()
    answer, code = host.ask(*argv)
    assert code == 2 and answer["ok"] is False and said in answer["error"]
    assert host.spawned == []


def test_on_a_combined_deployment_there_is_nothing_to_run(host):
    host.values["admin_surface"] = "combined"
    for argv in (["admin-surface", "start", "--minutes", "5"], ["admin-surface", "stop"], ["admin-surface", "status"]):
        answer, code = host.ask(*argv)
        assert code == 2 and answer["error"] == host.host_operator.NOT_ON_DEMAND
    assert host.ask("status") == (_status("combined"), 0)


def test_an_empty_list_of_networks_refuses_the_start(host):
    host.values["admin_allowed_networks"] = " , "
    host.start_launcher()
    answer, code = host.ask("admin-surface", "start", "--minutes", "5")
    from app.core import admin_run
    assert code == 2 and answer["error"] == admin_run.EMPTY_NETWORKS and "gateway" in answer["error"]
    assert host.spawned == []


def test_without_a_launcher_every_action_is_refused(host):
    assert not os.path.exists(os.path.join(host.run_dir, aod.STATE_FILE))      # the launcher never ran a pass
    for argv in (["admin-surface", "start", "--minutes", "5"], ["admin-surface", "stop"], ["admin-surface", "status"]):
        answer, code = host.ask(*argv)
        assert code == 2 and answer["error"] == host.host_operator.NO_LAUNCHER


def test_a_request_the_launcher_does_not_take_is_refused_and_withdrawn(host, monkeypatch):
    host.sup.tick()                                     # a state, but nothing takes requests afterwards
    monkeypatch.setattr(aod, "REQUEST_LIFETIME_SECONDS", 0.2)
    answer, code = host.ask("admin-surface", "start", "--minutes", "5")
    assert code == 2 and answer["error"] == host.host_operator.NOT_TAKEN
    assert [n for n in os.listdir(host.run_dir) if n.startswith("request-")] == []


def test_the_launchers_refusal_is_the_answer(host):
    host.sup.user_ready = False
    host.sup._ready = lambda: False
    host.start_launcher()
    answer, code = host.ask("admin-surface", "start", "--minutes", "5")
    assert code == 2 and answer["error"] == aod.STARTING_SENTENCE


def test_every_outcome_ends_in_one_json_line_on_standard_output(capsys):
    from app.core import host_operator
    code = host_operator.run(["admin-surface", "start", "--minutes", "abc"])
    out = capsys.readouterr()
    assert code == 2
    last = json.loads(out.out.strip().splitlines()[-1])
    assert last["ok"] is False and "invalid int value" in last["error"]
    assert "invalid int value" in out.err, "said on standard error too, as argparse says it"
    assert host_operator.run(["no-such-action"]) == 2
    out = capsys.readouterr()
    assert json.loads(out.out.strip().splitlines()[-1])["ok"] is False and "invalid choice" in out.err


_BEFORE_THE_APP = textwrap.dedent('''
    import json, os, sys
    sys.path[:0] = [{root!r}, os.path.join({root!r}, "tests")]
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    os.environ["ADMIN_SURFACE"] = "on_demand"
    os.environ["ADMIN_ALLOWED_NETWORKS"] = "192.0.2.0/24"
    from app.core import admin_on_demand
    admin_on_demand.RUN_DIR = {run_dir!r}
    from app.core.host_operator import run
    codes = [run(["admin-surface", "status"]), run(["admin-surface", "start", "--minutes", "5"]),
             run(["admin-surface", "stop"]), run(["admin-surface", "start", "--minutes", "x"])]
    loaded = sorted(m for m in sys.modules if m == "app.api.api_server" or m.startswith("sqlalchemy"))
    codes.append(run(["status"]))
    with_status = sorted(m for m in sys.modules if m.startswith("app.api"))
    # And with a database that answers: the counts are read, the web app still never loaded.
    import sqlalchemy as sa
    from sqlalchemy.orm import sessionmaker
    from app.core import database, models
    engine = sa.create_engine("sqlite:///" + {db!r}, connect_args={{"check_same_thread": False}})
    models.Base.metadata.create_all(engine, tables=[models.User.__table__, models.AccountInvitation.__table__,
                                                    models.Vault.__table__, models.SystemSetting.__table__])
    database.SessionLocal = sessionmaker(bind=engine)
    codes.append(run(["status"]))
    counted = sorted(m for m in sys.modules if m.startswith("app.api"))
    sys.stderr.write("LOADED " + json.dumps({{"codes": codes, "loaded": loaded, "with_status": with_status,
                                              "counted": counted}}) + "\\n")
''')


def _free(host, monkeypatch, *figures):
    """What is free at each look, the last one from then on; the clock moves by what each wait asks."""
    now, seen = [0.0], []

    def free():
        seen.append(now[0])
        return figures[min(len(seen), len(figures)) - 1]
    args, _refused = host.host_operator._parse(["admin-surface", "start", "--minutes", "30"])

    def ask(anyway=False):
        args.anyway = anyway
        real = host.host_operator.before_the_app

        def sleep(seconds):
            now[0] += seconds
            time.sleep(0.01)
        return real(args, clock=lambda: now[0], sleep=sleep, free=free)
    return ask, seen


NEEDS = aod.OPENING_BYTES


def test_a_start_the_memory_is_too_small_for_is_refused_and_nothing_is_started(host, monkeypatch):
    """Opening it in a vault of 384 MiB got the web server ended and the vault restarted. Mutations: the look left
    out; exit status 2 as for every refusal: caught."""
    host.start_launcher()
    ask, seen = _free(host, monkeypatch, NEEDS - 30 * 1024 * 1024, NEEDS - 1024 * 1024, NEEDS - 60 * 1024 * 1024)
    answer, code = ask()
    assert code == 3 and not host.spawned
    assert (answer["ok"], answer["reason"]) == (False, "not_enough_memory")
    assert (answer["needs_mib"], answer["free_mib"]) == (NEEDS >> 20, (NEEDS >> 20) - 1), "the most it found free"
    assert "Nothing was started" in answer["error"] and "--anyway" in answer["error"]
    assert "nobody can sign in while it is open" in answer["error"]
    assert "the vault itself may restart and cut everybody off" in answer["error"]
    assert seen[-1] == pytest.approx(host.host_operator.LOOK_FOR_MEMORY_SECONDS, abs=0.6), "a moment is no state"


def test_a_start_waits_for_memory_that_was_taken_for_a_moment(host, monkeypatch):
    """Mutation: refused at the first look: caught."""
    host.start_launcher()
    ask, seen = _free(host, monkeypatch, 0, 0, 0, NEEDS)
    answer, code = ask()
    assert code == 0 and answer["ok"] and len(seen) == 4 and len(host.spawned) == 1


def test_anyway_and_memory_that_cannot_be_read_start_it(host, monkeypatch):
    host.start_launcher()
    ask, seen = _free(host, monkeypatch, 0)
    assert ask(anyway=True)[1] == 0 and not seen and len(host.spawned) == 1
    ask, seen = _free(host, monkeypatch, 0)
    answer, code = ask()
    assert code == 0 and answer["already_running"] and not seen, "one that runs already needs no more"


def test_a_start_with_no_figure_for_the_memory_is_as_before(host, monkeypatch):
    host.start_launcher()
    ask, _seen = _free(host, monkeypatch, None)
    assert ask()[1] == 0 and len(host.spawned) == 1


@pytest.mark.parametrize("alarm,look", [(None, 10.0), (14, 6.0), (8, 0.0), (3, 0.0)])
def test_the_look_for_memory_leaves_the_start_its_time_under_the_callers_alarm(host, monkeypatch, alarm, look):
    monkeypatch.setattr(host.host_operator, "_alarm_left", lambda: alarm)
    now = [0.0]

    def sleep(seconds):
        now[0] += seconds
    refusal = host.host_operator._memory_problem(aod, lambda: now[0], sleep, lambda: 0)
    assert refusal["reason"] == "not_enough_memory" and now[0] == pytest.approx(look, abs=0.5)


def test_what_the_administration_takes_is_counted_the_same_everywhere():
    from app.core import hash_slots
    assert hash_slots.ADMIN_AT_REST_BYTES == aod.AT_REST_BYTES
    assert aod.OPENING_BYTES == aod.AT_REST_BYTES + hash_slots.PER_HASH_BYTES + aod.FIRST_USE_BYTES


def test_the_commands_own_memory_counts_as_free(monkeypatch):
    from app.core import host_operator, memory_limit
    monkeypatch.setattr(memory_limit, "free_now", lambda: 100)
    monkeypatch.setattr(memory_limit, "own_use", lambda: 45)
    monkeypatch.setattr(memory_limit, "for_the_vault", lambda: memory_limit.Reading(1 << 40, "a test"))
    assert host_operator._free_memory() == 145
    monkeypatch.setattr(memory_limit, "free_now", lambda: None)
    assert host_operator._free_memory() is None


@pytest.mark.parametrize("run_sftp,mib,starts", [
    ("true", 544, False), ("true", 565, False), ("true", 566, True), ("1", 544, False), ("false", 452, True),
    (None, 452, True), ("false", 451, False)])
def test_just_after_the_start_the_sftp_server_is_counted_before_it_has_taken_its_memory(monkeypatch, run_sftp, mib,
                                                                                       starts):
    """Opened in that moment in 512 and 544 MiB, the administration ended at the first sign-in to it. Mutations: what
    is free now alone; the SFTP server counted where none runs: caught."""
    from app.core import host_operator, memory_limit
    if run_sftp is None:
        monkeypatch.delenv("RUN_SFTP", raising=False)
    else:
        monkeypatch.setenv("RUN_SFTP", run_sftp)
    monkeypatch.setattr(memory_limit, "for_the_vault", lambda: memory_limit.Reading(mib << 20, "a test"))
    monkeypatch.setattr(memory_limit, "free_now", lambda: (mib - 204) << 20)       # the web server alone is up
    monkeypatch.setattr(memory_limit, "own_use", lambda: 45 << 20)
    now = [0.0]
    refusal = host_operator._memory_problem(aod, lambda: now[0], lambda s: now.__setitem__(0, now[0] + s),
                                            host_operator._free_memory)
    assert (refusal is None) is starts


def test_the_actions_answer_before_the_web_app_is_loaded(tmp_path):
    """A fresh interpreter, as the host command always is: after every admin-surface action, neither the web app nor
    even the database layer has been imported. status reads the database's counts, and loads the database layer for
    them but never the web app: with no database to answer (it is at 0.0.0.0 here), it still says the surface, and
    with one that answers, it gives the counts."""
    script = tmp_path / "before_the_app.py"
    script.write_text(_BEFORE_THE_APP.format(root=str(ROOT), run_dir=str(tmp_path / "no-launcher"),
                                             db=str(tmp_path / "counts.db")), encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    env.pop("ADMIN_SURFACE", None)
    proc = subprocess.run([sys.executable, str(script)], cwd=str(tmp_path), env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    assert proc.returncode == 0, proc.stderr[-3000:]
    line = [ln for ln in proc.stderr.splitlines() if ln.startswith("LOADED ")][-1]
    found = json.loads(line[len("LOADED "):])
    assert found["codes"] == [2, 2, 2, 2, 0, 0], found                # no launcher in this process tree
    assert found["loaded"] == [], found
    assert found["with_status"] == [] and found["counted"] == [], found
    answers = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
    assert len(answers) == 6
    status = answers[4]
    assert status["counts_unavailable"] and (status["people"], status["storage"], status["vaults"]) == (None,) * 3
    assert {k: status[k] for k in ("ok", "surface", "profile", "admin_surface")} == {
        "ok": True, "surface": "user", "profile": "standard",
        "admin_surface": {"running": False, "starting": False, "stopping": False, "until": None}}
    counted = answers[5]
    assert "counts_unavailable" not in counted, counted
    assert counted["people"] == {"total": 0, "active": 0, "suspended": 0, "invited_pending": 0}
    assert counted["vaults"] == 0 and counted["storage"]["used_bytes"] == 0
