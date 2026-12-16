"""The SFTP container's healthcheck reads the age of a heartbeat file, not the bound port.

A bound port says a process once called listen(). The old check (the port's hex in /proc/net/tcp)
therefore called a server healthy for as long as it existed -- through an accept loop that had
stopped turning, and through an upload whose thread was stuck in a storage write for good. Now the
server touches a file only while it is actually alive, and the check is that file's age.

Everything here runs the shipped code: the check is the command lifted out of the compose files
and run as a program; the accept loop is the real start_sftp_server() on a loopback port.
"""
from __future__ import annotations

import ast
import gc
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from app.sftp import heartbeat
from app.sftp import sftp_server as mod
from app.sftp.sftp_server import VaultSFTPHandle, _Liveness

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
COMPOSE_FILES = ("deploy/docker-compose.yml", "deploy/docker-compose.secure.yml")


def _until(predicate, seconds=15.0, what="the condition"):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("timed out waiting for " + what)


# ---- the file, and the check that reads it ----------------------------------------------------------

def test_a_beat_is_fresh_until_it_is_old_enough_to_be_stale(tmp_path):
    path = str(tmp_path / "hb")
    heartbeat.beat(path, now=1000.0)
    assert heartbeat.is_fresh(path, now=1000.0)
    assert heartbeat.is_fresh(path, now=1000.0 + heartbeat.STALE_AFTER_SECONDS - 1)
    assert not heartbeat.is_fresh(path, now=1000.0 + heartbeat.STALE_AFTER_SECONDS)
    # A second beat is what makes it fresh again -- not the first one's having happened.
    heartbeat.beat(path, now=1000.0 + heartbeat.STALE_AFTER_SECONDS)
    assert heartbeat.is_fresh(path, now=1000.0 + heartbeat.STALE_AFTER_SECONDS + 1)


def test_no_heartbeat_at_all_is_stale(tmp_path):
    assert heartbeat.age_seconds(str(tmp_path / "never-written")) is None
    assert not heartbeat.is_fresh(str(tmp_path / "never-written"))


def test_a_beat_from_the_future_does_not_pass_for_a_live_server(tmp_path):
    # A clock stepped back by an hour must not make a dead server look alive for an hour.
    path = str(tmp_path / "hb")
    heartbeat.beat(path, now=5000.0)
    assert heartbeat.is_fresh(path, now=5000.0 - 2)          # ordinary jitter
    assert not heartbeat.is_fresh(path, now=5000.0 - 3600)


def test_the_margin_covers_several_missed_beats_not_one_late_one():
    assert heartbeat.STALE_AFTER_SECONDS >= 4 * heartbeat.BEAT_SECONDS


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="no O_NOFOLLOW on this platform")
def test_a_beat_does_not_write_through_a_link_left_at_its_name(tmp_path):
    victim = tmp_path / "somebody-elses-file"
    victim.write_bytes(b"precious")
    link = tmp_path / "hb"
    os.symlink(str(victim), str(link))
    with pytest.raises(OSError):
        heartbeat.beat(str(link))
    assert victim.read_bytes() == b"precious"


def test_a_beat_asks_the_kernel_not_to_follow_a_link_on_every_platform_that_can(tmp_path, monkeypatch):
    # The test above is the behaviour, and it can only run where symlinks and O_NOFOLLOW exist --
    # which is not this development host. An untested flag is one that gets tidied away by
    # someone who cannot see why it is there, so the request itself is pinned everywhere: the
    # flag bit, when the platform defines it, is in the flags beat() opens the file with.
    opened = []
    real_open = os.open
    nofollow = 0x20000                                   # any bit will do; the real one where it exists
    monkeypatch.setattr(os, "O_NOFOLLOW", nofollow, raising=False)

    def spy(path, flags, *rest):
        opened.append(flags)
        return real_open(path, flags & ~nofollow, *rest)  # the host's open() need not know the bit
    monkeypatch.setattr(os, "open", spy)
    heartbeat.beat(str(tmp_path / "hb"))
    assert len(opened) == 1 and opened[0] & nofollow, "beat() opened its file without O_NOFOLLOW"


def test_the_check_needs_nothing_but_the_standard_library():
    # It runs every thirty seconds in the container, as a fresh interpreter. It must never come to
    # import the application (settings, the database layer) to read one file's age.
    tree = ast.parse((ROOT / "app/sftp/heartbeat.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
    assert imported == {"os", "sys", "tempfile", "time"}


def _healthcheck(compose_file):
    """The vault-sftp service's healthcheck block, read as text: this suite's dependency lock is
    the ONLY thing some CI lanes install, and no YAML reader is in it. The block is four scalar
    lines and one JSON-shaped list, which is all that is read.

    A reader that finds nothing must say so, never return an empty block for the caller to
    pass over: every miss below names the file and the service."""
    where = "%s, service vault-sftp" % compose_file
    text = (ROOT / compose_file).read_text(encoding="utf-8")
    if text.count("\n  vault-sftp:\n") != 1:
        raise AssertionError("the service block was not found exactly once in " + where)
    service = text[text.index("\n  vault-sftp:\n"):]
    body = []
    for ln in service.splitlines()[2:]:                  # past the blank and the service line
        if ln.strip() and not ln.startswith("    "):        # the next top-level key: the service ends
            break
        body.append(ln)
    heads = [i for i, ln in enumerate(body) if ln == "    healthcheck:"]
    if len(heads) != 1:
        raise AssertionError("no single healthcheck block in " + where)
    block = {}
    for ln in body[heads[0] + 1:]:
        if not ln.startswith("      "):                     # back out to the service's own keys
            break
        key, sep, value = ln.strip().partition(":")
        value = value.strip()
        if not sep or not value:
            raise AssertionError("a healthcheck line this reader cannot read in %s: %r" % (where, ln))
        block[key] = json.loads(value) if value.startswith("[") else (int(value) if value.isdigit() else value)
    if not isinstance(block.get("test"), list) or not block["test"]:
        raise AssertionError("no healthcheck argv read from " + where)
    return block


def _run_the_check(compose_file, heartbeat_file):
    """The compose file's own command, run as the container runs it: from the application root,
    with the server's environment."""
    test = _healthcheck(compose_file)["test"]
    assert test[0] == "CMD" and test[1] == "python", test
    env = dict(os.environ, SFTP_HEARTBEAT_FILE=str(heartbeat_file))
    return subprocess.run([sys.executable] + test[2:], cwd=str(ROOT), env=env,
                          capture_output=True, timeout=60).returncode


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_the_container_check_passes_on_a_fresh_beat_and_fails_on_a_stale_or_missing_one(compose_file, tmp_path):
    hb = tmp_path / "hb"
    assert _run_the_check(compose_file, hb) == 1, "no heartbeat file, and the check passed"
    heartbeat.beat(str(hb))
    assert _run_the_check(compose_file, hb) == 0
    old = time.time() - heartbeat.STALE_AFTER_SECONDS - 5
    os.utime(str(hb), (old, old))
    assert _run_the_check(compose_file, hb) == 1, "a stale heartbeat, and the check passed"


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_the_container_check_looks_at_no_port_and_opens_no_socket(compose_file):
    test = _healthcheck(compose_file)["test"]
    assert test == ["CMD", "python", "-B", "-m", "app.sftp.heartbeat"]
    # and it still flips a wedged container within minutes: the retries are what they were
    hc = _healthcheck(compose_file)
    assert (hc["interval"], hc["retries"]) == ("30s", 5)


def test_the_server_and_the_check_agree_on_where_the_file_is(monkeypatch, tmp_path):
    monkeypatch.setenv(heartbeat.HEARTBEAT_FILE_ENV, str(tmp_path / "elsewhere"))
    assert _Liveness().pulse() is None
    assert heartbeat.is_fresh() and (tmp_path / "elsewhere").exists()


# ---- what the file stands for -----------------------------------------------------------------------

def test_a_loop_that_keeps_turning_keeps_the_server_alive():
    live = _Liveness()
    live.turning("accept-loop", now=100.0)
    assert live.fault(now=100.0 + live.SILENT_AFTER_SECONDS - 1) is None
    assert live.fault(now=100.0 + live.SILENT_AFTER_SECONDS) == "accept-loop-silent"
    live.turning("accept-loop", now=100.0 + live.SILENT_AFTER_SECONDS)
    assert live.fault(now=100.0 + live.SILENT_AFTER_SECONDS + 1) is None


def test_only_a_loop_that_was_enrolled_can_be_missed():
    # The watchdog is optional (0 disables it). A server that never started one is not at fault
    # for its silence; one that did start it, is.
    live = _Liveness()
    live.turning("accept-loop", now=0.0)
    live.turning("accept-loop", now=500.0)
    assert live.fault(now=500.0) is None
    live.turning("write-progress", now=500.0)
    live.turning("accept-loop", now=500.0 + live.SILENT_AFTER_SECONDS)
    assert live.fault(now=500.0 + live.SILENT_AFTER_SECONDS) == "write-progress-silent"


class _Upload:
    """Anything that can be held weakly stands in for a handle here."""


def test_an_upload_told_to_stop_has_a_grace_to_unwind_and_then_is_a_fault():
    live = _Liveness()
    upload = _Upload()
    live.stopping(upload, now=10.0)
    assert live.fault(now=10.0 + live.UNWIND_GRACE_SECONDS - 1) is None
    assert live.fault(now=10.0 + live.UNWIND_GRACE_SECONDS) == "upload-not-unwinding"
    # ...and it recovers by itself the moment the stuck thread comes back and the handle closes.
    live.stopped(upload)
    assert live.fault(now=10.0 + live.UNWIND_GRACE_SECONDS) is None


def test_being_told_to_stop_a_second_time_does_not_restart_the_clock():
    # A handle the watchdog failed is marked again by its own close(). If that reset the clock, a
    # close() stuck for good would look forever as though it had only just begun.
    live = _Liveness()
    upload = _Upload()
    live.stopping(upload, now=10.0)
    live.stopping(upload, now=10.0 + live.UNWIND_GRACE_SECONDS - 1)
    assert live.fault(now=10.0 + live.UNWIND_GRACE_SECONDS) == "upload-not-unwinding"


def test_an_upload_that_no_longer_exists_cannot_hold_the_server_unhealthy():
    live = _Liveness()
    upload = _Upload()
    live.stopping(upload, now=10.0)
    del upload
    gc.collect()
    assert live.fault(now=10_000.0) is None


def test_the_file_is_touched_only_while_the_server_is_alive(tmp_path, monkeypatch):
    # The pin the whole design hangs on: a fault is reported by SILENCE. The file is not marked
    # bad, it just stops being touched, and its age does the rest.
    monkeypatch.setattr(mod, "safe_event", lambda *a, **k: None)
    path = str(tmp_path / "hb")
    live = _Liveness()
    live.turning("accept-loop", now=0.0)
    assert live.pulse(now=1.0, path=path) is None
    first = os.stat(path).st_mtime_ns
    old = time.time() - 1000
    os.utime(path, (old, old))
    assert live.pulse(now=live.SILENT_AFTER_SECONDS + 1.0, path=path) == "accept-loop-silent"
    assert abs(os.stat(path).st_mtime - old) < 2, "a server at fault touched its heartbeat"
    live.turning("accept-loop", now=live.SILENT_AFTER_SECONDS + 2.0)
    assert live.pulse(now=live.SILENT_AFTER_SECONDS + 2.0, path=path) is None
    assert os.stat(path).st_mtime_ns >= first and os.stat(path).st_mtime > old + 500


def test_a_heartbeat_that_cannot_be_written_is_a_fault_and_not_a_crash(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "safe_event", lambda *a, **k: None)
    live = _Liveness()
    assert live.pulse(path=str(tmp_path / "no-such-directory" / "hb")) == "heartbeat-unwritable"


def test_a_change_of_state_is_logged_once_not_on_every_beat(tmp_path, monkeypatch):
    codes = []
    monkeypatch.setattr(mod, "safe_event", lambda code, *a, **k: codes.append(code))
    path = str(tmp_path / "hb")
    live = _Liveness()
    live.turning("accept-loop", now=0.0)
    for t in (1.0, 2.0, 3.0):
        live.pulse(now=t, path=path)
    late = live.SILENT_AFTER_SECONDS + 5.0
    for t in (late, late + 1, late + 2):
        live.pulse(now=t, path=path)
    live.turning("accept-loop", now=late + 3)
    live.pulse(now=late + 3, path=path)
    assert codes == ["liveness.lost.accept-loop-silent", "liveness.restored"]


# ---- the handle tells it ----------------------------------------------------------------------------

@pytest.fixture()
def live(monkeypatch):
    fresh = _Liveness()
    monkeypatch.setattr(mod, "_liveness", fresh)
    return fresh


def _write_handle(tmp_path):
    handle = VaultSFTPHandle(flags=os.O_WRONLY)
    handle.writepath = str(tmp_path / "up_buffer")
    handle.writefile = open(handle.writepath, "wb")
    handle.finalizer = lambda path: None
    return handle


def test_an_interrupted_upload_counts_as_unwinding_until_its_close_returns(tmp_path, live):
    handle = _write_handle(tmp_path)
    assert live.fault(now=time.monotonic() + 10_000) is None        # an open upload is no fault
    handle.mark_interrupted()
    assert live.fault(now=time.monotonic() + 10_000) == "upload-not-unwinding"
    handle.close()
    assert live.fault(now=time.monotonic() + 10_000) is None


def test_a_close_that_fails_still_counts_as_gone(tmp_path, live, monkeypatch):
    # Otherwise one close() that raised would hold the container unhealthy until it restarted.
    handle = _write_handle(tmp_path)
    handle.mark_interrupted()

    def _boom(*ref):
        raise RuntimeError("something close() relies on went away")
    handle.upload_marker_ref = ("vault", "folder", "name", "token")      # the first thing close() touches
    monkeypatch.setattr(mod.upload_marker, "remove", _boom)
    with pytest.raises(RuntimeError):
        handle.close()
    handle.writefile.close()
    assert live.fault(now=time.monotonic() + 10_000) is None


# ---- the accept loop --------------------------------------------------------------------------------

def test_a_connection_does_not_inherit_the_listening_sockets_timeout():
    # The loop's wake-up interval is set on the listening socket. If accepted connections took it
    # over, every SFTP session would start with a five-second socket timeout.
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(heartbeat.BEAT_SECONDS)
    client = socket.create_connection(listener.getsockname(), timeout=5)
    try:
        accepted, _ = listener.accept()
        try:
            assert accepted.gettimeout() is None
        finally:
            accepted.close()
    finally:
        client.close()
        listener.close()
    # and the wake-up is an OSError, which is why its handler has to come first in the loop
    assert issubclass(socket.timeout, OSError)


def _listening_sockets(monkeypatch):
    """The server module's sockets that listen, as they start to: it binds port 0 (any free port, chosen by the
    system at the bind, so no other process can take it between a check and the bind), and the test connects to the
    port it got. Only the module's own name for the socket module is replaced, for the test."""
    import types
    listening = []

    class _Recorded(socket.socket):
        def listen(self, *args):
            result = super().listen(*args)
            listening.append(self)
            return result

    names = {name: getattr(socket, name) for name in dir(socket) if not name.startswith("__")}
    monkeypatch.setattr(mod, "socket", types.SimpleNamespace(**{**names, "socket": _Recorded}))
    return listening


def test_the_heartbeat_goes_stale_while_the_accept_loop_is_blocked_and_returns_with_it(tmp_path, monkeypatch):
    # The real start_sftp_server(), on a loopback port, with only its surroundings stubbed: no
    # Redis listener, no watchdog, the signal handler captured instead of installed (it is how the
    # server is stopped at the end).
    #
    # (mutation: the listening socket gets no timeout -> an idle loop never turns -> the beats
    #  stop with nobody connected. mutation: the loop does not say it has turned -> same.
    #  mutation: the timeout is caught after the closed-socket branch -> still turns, so that one
    #  is pinned by the order test below.)
    listening = _listening_sockets(monkeypatch)
    hb = tmp_path / "hb"
    live = _Liveness()
    live.SILENT_AFTER_SECONDS = 1.5
    beats = []
    real_beat = heartbeat.beat
    handlers = {}
    gate = threading.Event()
    entered = threading.Event()
    admit_all = {"block": False}

    def _admit(ip):
        if admit_all["block"]:
            entered.set()
            gate.wait(30)
        return False          # refused at the door: no session is ever started in this test

    monkeypatch.setenv(heartbeat.HEARTBEAT_FILE_ENV, str(hb))
    monkeypatch.setattr(heartbeat, "BEAT_SECONDS", 0.05)
    monkeypatch.setattr(heartbeat, "beat", lambda *a, **k: (real_beat(*a, **k), beats.append(1)))
    monkeypatch.setattr(mod, "_liveness", live)
    monkeypatch.setattr(mod, "safe_event", lambda *a, **k: None)
    monkeypatch.setattr(mod, "_sweep_sftp_tmp", lambda: None)
    monkeypatch.setattr(mod, "listen_for_terminations", lambda: None)
    monkeypatch.setattr(mod.signal, "signal", lambda signum, handler: handlers.setdefault(signum, handler))
    monkeypatch.setattr(mod._connection_admission, "admit", _admit)
    monkeypatch.setattr(mod.settings, "sftp_host", "127.0.0.1")
    monkeypatch.setattr(mod.settings, "sftp_port", 0)
    monkeypatch.setattr(mod.settings, "sftp_host_key_path", str(tmp_path / "host_key"))
    monkeypatch.setattr(mod.settings, "sftp_write_progress_timeout_seconds", 0)
    # The database work the server keeps up on threads of its own, which nothing stops when the server
    # stops: left running, each would go on for the rest of the test process, printing into the output
    # another test reads.
    from app.core import audit_privacy, settings_registry, sftp_versions, stand_in_hashes
    monkeypatch.setattr(settings_registry, "start", lambda *a, **k: None)
    monkeypatch.setattr(audit_privacy, "start", lambda *a, **k: None)
    monkeypatch.setattr(sftp_versions.Recorder, "start", lambda self, *a, **k: None)
    monkeypatch.setattr(stand_in_hashes, "prepare_in_background", lambda *a, **k: None)

    threads_before = set(threading.enumerate())
    server = threading.Thread(target=mod.start_sftp_server, daemon=True)
    server.start()
    _until(lambda: listening, what="the server to listen")
    port = listening[0].getsockname()[1]
    assert port != 0
    try:
        # 1. Idle, nobody connecting: the loop still TURNS -- it is not parked in accept() -- and so,
        #    well past the point at which a silent loop would be called dead, the file is still
        #    being touched.
        turns = set()
        _until(lambda: (turns.add(live._turned.get("accept-loop")), len(turns) >= 4)[1],
               what="an idle accept loop to keep turning")
        # The server's heartbeat thread, started before its loop first turned.
        (beater,) = [t for t in threading.enumerate()
                     if t.name == "sftp-heartbeat" and t not in threads_before]
        time.sleep(live.SILENT_AFTER_SECONDS + 0.3)
        assert live.fault() is None, "an idle server was called dead"
        idle = len(beats)
        _until(lambda: len(beats) >= idle + 3, what="an idle server to go on beating")
        assert heartbeat.is_fresh(str(hb))
        # The watchdog is off in this test (0 disables it): a loop that was never started is not
        # one whose silence counts.
        assert set(live._turned) == {"accept-loop"}

        # 2. The loop blocks (here: inside the admission step). The beats STOP.
        admit_all["block"] = True
        client = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            assert entered.wait(15), "the connection never reached the loop"
            # Noticed by the heartbeat thread itself, not only by a check from here: a turn of that
            # thread that found the server alive just before the limit can write its beat just after
            # it. Once one of its turns has found the fault, every later turn finds it too.
            _until(lambda: live._reported == "accept-loop-silent",
                   what="the heartbeat thread to notice the blocked loop")
            stopped_at = len(beats)
            time.sleep(0.5)                                   # ten beat intervals
            assert len(beats) == stopped_at, "the heartbeat went on while the accept loop was blocked"

            # 3. It comes back: so do the beats. Nothing had to restart.
            admit_all["block"] = False
            gate.set()
            _until(lambda: len(beats) >= stopped_at + 3, what="the beats to resume")
            assert live.fault() is None
        finally:
            client.close()
    finally:
        gate.set()
        _until(lambda: handlers, what="the server to install its signal handler")
        next(iter(handlers.values()))(15, None)
        server.join(15)
    assert not server.is_alive(), "the server did not stop"
    # 4. A server that has stopped stops beating: its heartbeat thread ends (a turn under way when
    #    the server stopped may still write its beat first), and nothing beats after that.
    beater.join(15)
    assert not beater.is_alive(), "the heartbeat thread went on after the server stopped"
    final = len(beats)
    time.sleep(0.3)
    assert len(beats) == final
    # 5. Nothing it started outlives it here.
    assert [t.name for t in threading.enumerate() if t not in threads_before and t.is_alive()] == []


def _handler_names(handler):
    t = handler.type
    if t is None:
        return []
    return [ast.unparse(e) for e in (t.elts if isinstance(t, ast.Tuple) else [t])]


def test_the_wake_up_is_handled_before_the_branch_for_a_closed_socket():
    # socket.timeout IS an OSError. Caught by the OSError branch it would still loop (that branch
    # continues unless the server is stopping) -- but the day that branch learns to do anything
    # else with an error from accept(), an idle server would start doing it every five seconds.
    tree = ast.parse(Path(mod.__file__).read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "start_sftp_server")
    loop = next(n for n in fn.body if isinstance(n, ast.While))
    tries = [n for n in loop.body if isinstance(n, ast.Try)]
    assert len(tries) == 1
    names = [name for h in tries[0].handlers for name in _handler_names(h)]
    assert names.index("socket.timeout") < names.index("OSError")
    wake = next(h for h in tries[0].handlers if _handler_names(h) == ["socket.timeout"])
    assert [type(s) for s in wake.body] == [ast.Continue]


_DISABLED_WATCHDOG_SERVER = r'''
import json, os, socket, sys, threading, time
from types import SimpleNamespace
from app.sftp import heartbeat
from app.sftp import sftp_server as mod

port, hb, host_key = int(sys.argv[1]), sys.argv[2], sys.argv[3]
os.environ[heartbeat.HEARTBEAT_FILE_ENV] = hb
# The clock the server reads, with a hand on it. Real time carries on underneath (the file's
# mtime, the beat interval); only what the loops stamp and what the fault is judged against move.
offset = [0.0]
mod.time = SimpleNamespace(monotonic=lambda: time.monotonic() + offset[0], sleep=time.sleep, time=time.time)
heartbeat.BEAT_SECONDS = 0.05
handlers = {}
mod.safe_event = lambda *a, **k: None
mod._sweep_sftp_tmp = lambda: None
mod.listen_for_terminations = lambda: None
mod.signal.signal = lambda signum, handler: handlers.setdefault(signum, handler)
# The deployment's settings, given as a deployment gives them, in the environment, and on the settings object too. This
# process has not started its runtime: the server starts it before it reads a setting, and that installs the settings
# from the environment. Set on the object alone, the watchdog's 0 would go back to its default and the watchdog would
# be started.
for name, value in (("sftp_host", "127.0.0.1"), ("sftp_port", port), ("sftp_host_key_path", host_key),
                    ("sftp_write_progress_timeout_seconds", 0)):       # the watchdog is OFF
    os.environ[name.upper()] = str(value)
    setattr(mod.settings, name, value)

def mtime():
    try:
        return os.stat(hb).st_mtime_ns
    except OSError:
        return None

def until(pred, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.02)
    return False

server = threading.Thread(target=mod.start_sftp_server, daemon=True)
server.start()
out = {}
try:
    out["started"] = until(lambda: mtime() is not None and handlers)
    first = mtime()
    out["beating"] = until(lambda: mtime() != first)
    # Now well past the point at which any loop that was enrolled and never turned is silent.
    offset[0] = mod._Liveness.SILENT_AFTER_SECONDS + 1
    time.sleep(0.3)                                    # several beat intervals at the new time
    before = mtime()
    out["still_beating"] = until(lambda: mtime() != before)
    out["fault"] = mod._liveness.fault()
    out["fresh"] = heartbeat.is_fresh()
    out["threads"] = sorted(t.name for t in threading.enumerate() if t.name.startswith("sftp-"))
finally:
    for h in handlers.values():
        h(15, None)
    server.join(15)
print(json.dumps(out))
'''


def test_a_server_with_the_watchdog_switched_off_stays_healthy(tmp_path):
    # SFTP_WRITE_PROGRESS_TIMEOUT_SECONDS=0 is documented: it disables the watchdog. Then no
    # watchdog thread exists, so it can never turn -- and if it were enrolled anyway (at startup,
    # at import, in the liveness object's own constructor, "so silence is caught from t=0") its
    # permanent silence would be a fault, the beats would stop half a minute after every start,
    # and Docker would restart the container for ever on a supported configuration. The loop is
    # enrolled ONLY when it is started, and this holds that.
    #
    # In a fresh interpreter, so an enrolment at import time cannot hide behind the test
    # instance; judged by what the container sees -- the file keeps being beaten and the check
    # passes -- not by the liveness object's tables. Nothing connects to it, so it listens on whatever port the
    # system gives it at its bind (0).
    hb = tmp_path / "hb"
    r = subprocess.run([sys.executable, "-c", _DISABLED_WATCHDOG_SERVER, "0", str(hb),
                        str(tmp_path / "host_key")],
                       cwd=str(ROOT), capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-2000:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["started"] and out["beating"], out
    assert out["threads"] == ["sftp-heartbeat"], out             # no watchdog thread at all
    assert out["fault"] is None, "a server with the watchdog off was called dead: %r" % out
    assert out["still_beating"] and out["fresh"], out
    # ...and the container's own check, on the file that server left behind, agrees.
    assert _run_the_check("deploy/docker-compose.yml", hb) == 0


class _StopBeforeListening(Exception):
    """Raised where the server would decide how connections agree their keys: just after it decided whether to
    start the watchdog, and before it opens a socket."""


def _start_until_the_watchdog_is_decided(monkeypatch, live, database_first):
    """Run start_sftp_server() in this process, up to the point after the watchdog decision, in a process whose
    runtime is not started, with SFTP_WRITE_PROGRESS_TIMEOUT_SECONDS=0 set on the settings object alone and not in
    the environment (where the default, 120, holds). Whether the watchdog was started is returned.

    ``database_first``: whether a background thread of the server's reaches the database, and so starts the
    runtime, before the server reads the watchdog's setting. Here that thread is the sign-in stand-ins' count, run
    on the spot instead of on its thread; nothing else is started."""
    from app.core import audit_privacy, config, request_context, settings_registry, sftp_versions, stand_in_hashes
    from app.sftp import kex_policy

    def the_count(*a, **k):
        if database_first:
            config.initialize_runtime(interactive=False)   # what opening the database does in a fresh process

    def stop_here(*a, **k):
        raise _StopBeforeListening()

    monkeypatch.delenv("SFTP_WRITE_PROGRESS_TIMEOUT_SECONDS", raising=False)
    monkeypatch.setattr(config, "_runtime_initialized", False)      # put back by conftest.py at the end
    monkeypatch.setattr(mod.settings, "sftp_write_progress_timeout_seconds", 0)
    monkeypatch.setattr(request_context, "set_process_default_channel", lambda *a, **k: None)
    monkeypatch.setattr(mod, "server_host_key", lambda path: None)
    monkeypatch.setattr(mod, "safe_event", lambda *a, **k: None)
    monkeypatch.setattr(mod, "_sweep_sftp_tmp", lambda: None)
    monkeypatch.setattr(mod, "listen_for_terminations", lambda: None)
    monkeypatch.setattr(settings_registry, "start", lambda *a, **k: None)
    monkeypatch.setattr(audit_privacy, "start", lambda *a, **k: None)
    monkeypatch.setattr(sftp_versions.Recorder, "start", lambda self, *a, **k: None)
    monkeypatch.setattr(stand_in_hashes, "prepare_in_background", the_count)
    monkeypatch.setattr(mod.tripwire_heartbeat, "start_sftp", lambda *a, **k: None)
    monkeypatch.setattr(mod._write_progress, "run", lambda *a, **k: None)
    monkeypatch.setattr(kex_policy, "disabled_kex", stop_here)
    with pytest.raises(_StopBeforeListening):
        mod.start_sftp_server()
    return "write-progress" in live._turned


def test_the_server_starts_on_the_same_settings_whichever_of_its_threads_reaches_the_database_first(monkeypatch,
                                                                                                    live):
    # The runtime installs the settings from the environment once per process, when it is started, and the first
    # code that opens the database starts it. A server whose runtime was not started had its own background
    # threads (the sign-in stand-ins counted, the panel's settings and recording levels loaded, its version
    # recorded) start it: whenever one of them got there first, the settings were put back under the server while
    # it read them, and whether the watchdog ran depended on which thread was quicker. The server now starts its
    # runtime itself before it reads a setting or starts a thread, so the order of its threads changes nothing:
    # here the environment's 120 holds either way.
    #
    # (mutation: drop the runtime start at the top of start_sftp_server -> the thread that reaches the database
    #  first decides, and the two starts below disagree.)
    with monkeypatch.context() as m:
        started_when_the_thread_was_first = _start_until_the_watchdog_is_decided(m, live, database_first=True)
    live._turned.clear()
    with monkeypatch.context() as m:
        started_when_the_server_was_first = _start_until_the_watchdog_is_decided(m, live, database_first=False)
    assert started_when_the_thread_was_first == started_when_the_server_was_first, (
        "the watchdog ran or not depending on whether a background thread reached the database first")
    assert started_when_the_server_was_first, "the start did not read its settings from the started runtime"


def test_the_watchdog_loop_says_it_is_turning(monkeypatch, live):
    # It is enrolled when the server starts it; from then on its silence turns the container
    # unhealthy. So it has to actually speak, every time round. No upload is involved here.
    monkeypatch.setattr(mod.settings, "sftp_write_progress_timeout_seconds", 4)   # one turn a second
    stop = threading.Event()
    loop = threading.Thread(target=mod._WriteProgressWatchdog().run, args=(stop,), daemon=True)
    loop.start()
    try:
        _until(lambda: "write-progress" in live._turned, what="the watchdog loop to say it turned")
    finally:
        stop.set()
        loop.join(10)


def test_the_watchdog_is_enrolled_only_when_it_is_started_and_by_whoever_starts_it():
    # Enrolled unconditionally, a server with the watchdog switched off would go unhealthy for good
    # after thirty seconds. Enrolled only by the thread's own first turn, a thread that never got
    # going would never be missed -- so the starter does it, in the same block as the start.
    tree = ast.parse(Path(mod.__file__).read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "start_sftp_server")
    enrol = "_liveness.turning('write-progress')"
    at_top = [ast.unparse(s) for s in fn.body]
    assert enrol not in at_top
    guarded = [n for n in fn.body if isinstance(n, ast.If)
               and "sftp_write_progress_timeout_seconds > 0" in ast.unparse(n.test)]
    assert len(guarded) == 1
    block = [ast.unparse(s) for s in guarded[0].body]
    assert sum(1 for s in block if "_write_progress.run" in s and ".start()" in s) == 1
    assert block.count(enrol) == 1


# ---- the numbers the two ends share -----------------------------------------------------------------

def test_the_timings_leave_the_watchdog_room_to_work():
    # A loop is called silent only after several of its turns have been missed.
    assert _Liveness.SILENT_AFTER_SECONDS >= 4 * heartbeat.BEAT_SECONDS
    # The watchdog sweeps at least every five seconds (see its run()); so does the accept loop wake.
    assert heartbeat.BEAT_SECONDS <= 5
