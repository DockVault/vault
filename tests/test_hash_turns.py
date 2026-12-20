"""Password hashes take turns, as many at once as the container's memory leaves room for (app/core/hash_slots.py).

  * the count follows the memory limit: one on a 336 MiB container (where two sign-ins at once reached 331-335 MiB
    and four got the web server ended), four on 512 MiB, eight from 768 MiB, eight when nothing can be read;
  * the limit is the container's cgroup (v2 or v1); where it has none, or one above the host's memory, it is what
    the host had free as the vault started plus what the vault used then (read once, and said with the count), and
    the start says when it is less than a vault needs to sign anyone in;
  * one hash takes PER_HASH_BYTES, the hasher's own memory cost;
  * at most that many hashes run at once, across the threads of a process and across processes (a lock file
    each);
  * on the event loop a hash never waits for a turn; in a thread it waits at most its wait; either way a turn that
    does not come is Busy (503 with Retry-After), and a password check that got no turn is never "wrong password";
  * a request's turn, taken before its database session, is the one its offloaded hash runs on, and is given back
    only when the last hash on it ends;
  * every Argon2 call of the vault runs inside a turn.
"""
import ast
import asyncio
import os
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from app.core import hash_slots as H  # noqa: E402
from app.core import memory_limit as M  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
MiB = 1024 * 1024
_flock = pytest.mark.skipif(not hasattr(os, "getuid") or sys.platform == "win32",
                            reason="the turns are shared through flock, which this system does not have")


@pytest.fixture
def one_turn(monkeypatch):
    """This process with a single turn of its own (the conftest gives each test fresh turns; this narrows them)."""
    monkeypatch.setattr(H, "_turns", H._Turns(1, None))
    return H._turns


# ---- how many ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("limit_mib,turns", [
    (200, 1), (300, 1), (336, 1), (383, 1), (384, 2), (512, 4), (640, 6), (767, 7), (768, 8), (4096, 8),
])
def test_the_turns_follow_the_memory_limit(limit_mib, turns):
    assert H.turns_for(limit_mib * MiB) == turns


def test_with_no_limit_read_the_most():
    assert H.turns_for(None) == H.MOST == 8


def test_one_hash_takes_the_hashers_memory_cost():
    from app.core.security import password_hasher
    assert H.PER_HASH_BYTES == password_hasher.memory_cost * 1024 == 64 * MiB


def _system(tmp_path, **files):
    """A system's files laid out under tmp_path: the cgroup's and /proc's, by the names memory_limit reads."""
    paths = {"max": M.CGROUP_V2, "current": M.CGROUP_V2_CURRENT, "stat": M.CGROUP_V2_STAT, "v1": M.CGROUP_V1,
             "v1_usage": M.CGROUP_V1_USAGE, "v1_stat": M.CGROUP_V1_STAT, "meminfo": M.MEMINFO, "statm": M.STATM}
    for name, text in files.items():
        path = tmp_path / paths[name]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="ascii")
    return str(tmp_path)


def _meminfo(total_mib, available_mib):
    return (f"MemTotal:       {total_mib * 1024} kB\nMemFree:          1000 kB\n"
            f"MemAvailable:   {available_mib * 1024} kB\nBuffers:          100 kB\n")


def test_the_limit_is_the_cgroup_v2_one(tmp_path):
    root = _system(tmp_path, max=f"{336 * MiB}\n", meminfo=_meminfo(32 * 1024, 30 * 1024))
    assert M.for_the_vault(root) == (336 * MiB, "its container's limit")


def test_the_limit_is_the_cgroup_v1_one(tmp_path):
    root = _system(tmp_path, v1=f"{512 * MiB}\n", meminfo=_meminfo(32 * 1024, 30 * 1024))
    assert M.for_the_vault(root) == (512 * MiB, "its container's limit")


def test_with_no_cgroup_limit_it_is_what_the_host_had_free_and_what_the_vault_used(tmp_path):
    """A 512 MiB server, the vault with no limit of its own: the database, the cache and the system use some of the
    host's memory, so the vault may use what was free as it started and what it used then, not all 512 MiB. Its
    file cache is not counted twice: MemAvailable counts it already."""
    root = _system(tmp_path, max="max\n", v1="9223372036854771712\n", meminfo=_meminfo(512, 250),
                   current=f"{180 * MiB}\n", stat=f"anon {140 * MiB}\nfile {30 * MiB}\nkernel 0\n")
    reading = M.for_the_vault(root)
    assert reading.limit == (250 + 150) * MiB
    assert reading.how == ("what the host had free as the vault started, 250 MiB, and what the vault used then, "
                           "150 MiB")
    assert M.container_limit(root) is None
    assert H.turns_for(reading.limit) == 2


def test_a_limit_above_the_hosts_memory_counts_what_is_free(tmp_path):
    root = _system(tmp_path, max=f"{4096 * MiB}\n", meminfo=_meminfo(512, 250),
                   current=f"{150 * MiB}\n", stat="file 0\n")
    assert M.for_the_vault(root).limit == 400 * MiB


def test_a_limit_above_the_hosts_memory_yet_below_what_was_counted_is_the_limit(tmp_path):
    """The host's figures do not add up exactly (the vault's memory and the free memory are read a moment apart): the
    smaller of the container's limit and what was counted."""
    root = _system(tmp_path, max=f"{520 * MiB}\n", meminfo=_meminfo(512, 400),
                   current=f"{150 * MiB}\n", stat="file 0\n")
    assert M.for_the_vault(root) == (520 * MiB, "its container's limit")


def test_a_limit_below_what_is_free_is_the_limit(tmp_path):
    root = _system(tmp_path, max=f"{336 * MiB}\n", meminfo=_meminfo(1024, 900),
                   current=f"{150 * MiB}\n", stat="file 0\n")
    assert M.for_the_vault(root).limit == 336 * MiB


def test_cgroup_v1_usage_less_its_cache(tmp_path):
    root = _system(tmp_path, v1="9223372036854771712\n", meminfo=_meminfo(2048, 1000),
                   v1_usage=f"{300 * MiB}\n", v1_stat=f"cache {40 * MiB}\ntotal_cache {100 * MiB}\n")
    assert M.for_the_vault(root).limit == (1000 + 200) * MiB


def test_outside_a_container_its_own_resident_memory(tmp_path):
    pages = 150 * MiB // os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else None
    if pages is None:
        pytest.skip("no page size on this system")
    root = _system(tmp_path, meminfo=_meminfo(2048, 1000), statm=f"999999 {pages} 10 1 0 5 0\n")
    assert M.for_the_vault(root).limit == 1150 * MiB


def test_no_free_figure_is_the_hosts_memory(tmp_path):
    root = _system(tmp_path, meminfo=f"MemTotal: {2048 * 1024} kB\n")
    assert M.for_the_vault(root) == (2048 * MiB, "the host's memory")


def test_nothing_read_is_none(tmp_path):
    assert M.for_the_vault(str(tmp_path)) == (None, "nothing that could be read")


def test_the_count_is_read_once_and_said_with_the_memory(tmp_path, monkeypatch, capsys):
    root = _system(tmp_path, max=f"{336 * MiB}\n", meminfo=_meminfo(32 * 1024, 30 * 1024))
    reads = []
    real = M.for_the_vault
    monkeypatch.setattr(M, "for_the_vault", lambda: reads.append(1) or real(root))
    monkeypatch.setattr(H, "_turns", None)
    assert H.turns().count == 1 and H.turns().count == 1
    assert reads == [1]
    assert capsys.readouterr().out == ("Password hashes: 1 at once for the 336 MiB this vault may use, counted from "
                                       "its container's limit\n")


def test_below_what_a_sign_in_needs_the_start_says_so(tmp_path, monkeypatch, capsys):
    root = _system(tmp_path, max=f"{240 * MiB}\n", meminfo=_meminfo(32 * 1024, 30 * 1024))
    real = M.for_the_vault
    monkeypatch.setattr(M, "for_the_vault", lambda: real(root))
    monkeypatch.setattr(H, "_turns", None)
    H.turns()
    assert capsys.readouterr().out == (
        "Password hashes: 1 at once for the 240 MiB this vault may use, less than the about 270 MiB a vault needs to "
        "sign anyone in, counted from its container's limit. A sign-in may get the web server ended by the system\n")


def test_the_limit_said_as_a_person_reads_it():
    assert M.describe(336 * MiB) == "336 MiB"
    assert M.describe(4096 * MiB) == "4096 MiB"
    assert M.describe(16 * 1024 * MiB) == "16 GiB"


# ---- at most that many at once -----------------------------------------------------------------------------------

def _count_at_once(turns_count, workers, monkeypatch):
    monkeypatch.setattr(H, "_turns", H._Turns(turns_count, None))
    state = {"now": 0, "peak": 0}
    lock = threading.Lock()
    errors = []

    def hash_one():
        try:
            with H.turn(wait=30):
                with lock:
                    state["now"] += 1
                    state["peak"] = max(state["peak"], state["now"])
                time.sleep(0.05)
                with lock:
                    state["now"] -= 1
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=hash_one) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not errors
    return state["peak"]


@pytest.mark.parametrize("count", [1, 2, 4])
def test_no_more_hashes_at_once_than_turns(count, monkeypatch):
    assert _count_at_once(count, count * 4, monkeypatch) == count


def test_a_real_password_check_takes_a_turn(one_turn):
    from app.core.security import hash_password, verify_password
    stored = hash_password("correct horse battery staple")
    index = one_turn.try_take()
    try:
        started = time.monotonic()
        with pytest.raises(H.Busy):
            run_in_thread(lambda: verify_password("correct horse battery staple", stored), wait=0.2)
        assert time.monotonic() - started < 5
    finally:
        one_turn.give_back(index)
    assert verify_password("correct horse battery staple", stored) is True


def run_in_thread(fn, wait):
    """Run fn in a thread of its own with the threads' wait set to ``wait``; return or raise what it did."""
    out = {}
    saved = H.THREAD_WAIT_SECONDS
    H.THREAD_WAIT_SECONDS = wait
    try:
        def body():
            try:
                out["value"] = fn()
            except BaseException as exc:  # noqa: BLE001
                out["error"] = exc
        t = threading.Thread(target=body)
        t.start()
        t.join(60)
    finally:
        H.THREAD_WAIT_SECONDS = saved
    if "error" in out:
        raise out["error"]
    return out.get("value")


def test_a_check_that_got_no_turn_is_busy_never_a_wrong_password(one_turn):
    """verify_password answers False for anything that goes wrong inside its check: a turn that did not come is taken
    outside that, so it is the busy answer and never counted as a wrong password."""
    from app.core.security import verify_password
    index = one_turn.try_take()
    try:
        with pytest.raises(H.Busy) as caught:
            run_in_thread(lambda: verify_password("x", "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaA"), 0.05)
        assert caught.value.status_code == 503
        assert caught.value.headers["Retry-After"] == str(H.RETRY_AFTER_SECONDS)
    finally:
        one_turn.give_back(index)


def test_on_the_event_loop_a_hash_never_waits(one_turn, monkeypatch):
    monkeypatch.setattr(H, "THREAD_WAIT_SECONDS", 30)
    monkeypatch.setattr(H, "_serving", True)
    index = one_turn.try_take()

    async def on_the_loop():
        started = time.monotonic()
        with pytest.raises(H.Busy):
            with H.turn():
                pass
        return time.monotonic() - started

    try:
        assert run_coroutine(on_the_loop()) < 1
    finally:
        one_turn.give_back(index)


def test_before_its_server_serves_a_hash_on_the_event_loop_waits_for_its_turn(one_turn, monkeypatch):
    """A web server's start makes the first administrator on its event loop, before any request is answered there:
    a turn another process of the container holds is waited for, not refused (the administrator would not be
    made)."""
    monkeypatch.setattr(H, "_serving", False)
    index = one_turn.try_take()
    threading.Timer(0.3, one_turn.give_back, args=(index,)).start()

    async def start():
        with H.turn():
            return "made"

    assert run_coroutine(start()) == "made"


# What a server's start still does once it says it serves: nothing of it hashes a password.
_AFTER_SERVING = {
    "lifespan": ["group_calls.mark_started()", "background_maintenance.start_background(_require_engine)"],
    "_on_demand_administration_lifespan": [],
}


@pytest.mark.parametrize("lifespan", sorted(_AFTER_SERVING))
def test_a_server_says_it_serves_as_its_start_ends(lifespan):
    import inspect
    import app.api.api_server as server
    lines = [ln.strip() for ln in inspect.getsource(getattr(server, lifespan)).splitlines()]
    call = "hash_slots.serving()"
    assert lines.count(call) == 1, f"{lifespan} never says it serves: a hash on its loop would wait while requests wait"
    said = lines.index(call)
    after = lines[said + 1:lines.index("yield", said)]
    assert [ln for ln in after if ln and not ln.startswith(("#", "from "))] == _AFTER_SERVING[lifespan], (
        f"{lifespan} does more after it says it serves than it did")
    if lifespan == "lifespan":
        assert any("_seed_admin_user()" in ln for ln in lines[:said]), "the first administrator is made after the start"


def test_in_a_thread_a_hash_waits_at_most_its_wait(one_turn):
    index = one_turn.try_take()
    try:
        started = time.monotonic()
        with pytest.raises(H.Busy):
            run_in_thread(lambda: H.turn().__enter__(), wait=0.3)
        assert 0.25 <= time.monotonic() - started < 5
    finally:
        one_turn.give_back(index)


def test_a_thread_gets_the_turn_given_back_while_it_waits(one_turn):
    index = one_turn.try_take()
    threading.Timer(0.2, one_turn.give_back, args=(index,)).start()

    def body():
        with H.turn():
            return "hashed"

    assert run_in_thread(body, wait=10) == "hashed"


# ---- a request's turn ----------------------------------------------------------------------------------------------

def test_the_requests_turn_is_the_one_its_offloaded_hash_runs_on(one_turn):
    """The sign-in routes take their turn as a dependency before the database session; the hash they hand to a thread
    (run_offloaded carries the context) runs on it, so with a single turn a sign-in is never refused by its own."""
    from app.core.auth_offload import run_offloaded

    def hash_in_the_thread():
        with H.turn():
            return one_turn.try_take()           # the only turn is the request's: none is free

    async def request():
        dependency = H.take_for_request()
        await dependency.__anext__()
        try:
            return await run_offloaded(hash_in_the_thread)
        finally:
            with pytest.raises(StopAsyncIteration):
                await dependency.__anext__()

    assert run_coroutine(request()) is None
    assert one_turn.try_take() == 0                # given back when the request ended
    one_turn.give_back(0)


def test_a_request_waits_for_its_turn_holding_no_thread_and_is_busy_after_its_wait(one_turn, monkeypatch):
    monkeypatch.setattr(H, "REQUEST_WAIT_SECONDS", 0.3)
    index = one_turn.try_take()

    async def request():
        ticks = {"n": 0}

        async def heartbeat():
            while True:
                ticks["n"] += 1
                await asyncio.sleep(0.01)

        beat = asyncio.create_task(heartbeat())
        started = time.monotonic()
        try:
            with pytest.raises(H.Busy):
                await H.take_for_request().__anext__()
        finally:
            beat.cancel()
        return time.monotonic() - started, ticks["n"]

    try:
        waited, ticks = run_coroutine(request())
    finally:
        one_turn.give_back(index)
    assert 0.25 <= waited < 5
    assert ticks >= 10, "the loop did not run while the request waited for its turn"


def test_a_turn_is_given_back_only_when_its_last_hash_ends(one_turn):
    """A request that ends (a client gone) while the thread it handed its hash to still runs it gives its turn back
    when that hash ends, not before: the memory is still in use until then."""
    index = one_turn.try_take()
    held = H.Turn(one_turn, index)
    assert held.ride()
    held.release()
    assert one_turn.try_take() is None
    held.alight()
    assert one_turn.try_take() == index
    one_turn.give_back(index)
    assert not held.ride(), "a turn given back carries no more hashes"


def _call(app, path):
    """One GET through the ASGI app, in memory: (status, body)."""
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "http",
             "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "", "headers": [],
             "client": ("127.0.0.1", 1), "server": ("test", 80)}
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    async def go():
        await app(scope, receive, send)
        return sent[0]["status"], b"".join(m.get("body", b"") for m in sent[1:])

    return run_coroutine(go())


def test_through_the_framework_the_offloaded_hash_rides_the_dependencys_turn(one_turn):
    """As FastAPI resolves a route: the dependency's turn reaches the endpoint and the thread run_offloaded hands
    the hash to, so the route's one turn serves its hash; a second request waits, then is busy."""
    import json
    from fastapi import Depends, FastAPI
    from app.core.auth_offload import run_offloaded

    app = FastAPI()

    def hash_in_the_thread():
        with H.turn():
            return {"other_free": one_turn.try_take() is not None}

    @app.get("/hash")
    async def route(_turn: None = Depends(H.take_for_request)):
        return await run_offloaded(hash_in_the_thread)

    status, body = _call(app, "/hash")
    assert status == 200 and json.loads(body) == {"other_free": False}
    assert one_turn.try_take() == 0, "the request's turn was not given back when it ended"
    one_turn.give_back(0)


# ---- across processes ----------------------------------------------------------------------------------------------

@_flock
def test_the_turns_are_shared_by_the_processes_of_a_container(tmp_path):
    directory = tmp_path / "turns"
    directory.mkdir(mode=0o700)
    here = H._Turns(1, str(directory))
    index = here.try_take()
    assert index == 0
    script = textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {str(ROOT)!r})
        from app.core import hash_slots as H
        other = H._Turns(1, {str(directory)!r})
        print("free" if other.try_take() is not None else "taken")
    """)
    run = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=120)
    assert run.stdout.strip() == "taken", run.stderr[-2000:]
    here.give_back(index)
    run = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=120)
    assert run.stdout.strip() == "free", run.stderr[-2000:]


@_flock
def test_a_process_that_ends_gives_its_turn_back(tmp_path):
    directory = tmp_path / "turns"
    directory.mkdir(mode=0o700)
    script = textwrap.dedent(f"""
        import os, sys
        sys.path.insert(0, {str(ROOT)!r})
        from app.core import hash_slots as H
        H._Turns(1, {str(directory)!r}).try_take()
        os._exit(0)
    """)
    subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=120, check=True)
    assert H._Turns(1, str(directory)).try_take() == 0


@_flock
def test_a_directory_another_user_could_write_is_not_used(tmp_path, monkeypatch):
    shared = tmp_path / f"dockvault-hash-turns-{os.getuid()}"
    shared.mkdir(mode=0o777)
    os.chmod(shared, 0o777)
    monkeypatch.setattr(H.tempfile, "gettempdir", lambda: str(tmp_path))
    assert H._shared_directory() is None
    os.chmod(shared, 0o700)
    assert H._shared_directory() == str(shared)


# ---- every Argon2 call runs inside a turn ----------------------------------------------------------------------------

_ARGON2_CALLS = {("password_hasher", "hash"), ("password_hasher", "verify"), ("low_level", "hash_secret"),
                 ("low_level", "hash_secret_raw"), ("low_level", "verify_secret")}


def _argon2_calls(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if (node.func.value.id, node.func.attr) in _ARGON2_CALLS:
                yield node


def _inside_a_turn(tree, call):
    for node in ast.walk(tree):
        if isinstance(node, ast.With) and any(
                isinstance(item.context_expr, ast.Call) and isinstance(item.context_expr.func, ast.Attribute)
                and item.context_expr.func.attr == "turn" for item in node.items):
            if any(inner is call for inner in ast.walk(node)):
                return True
    return False


def test_every_argon2_call_of_the_vault_runs_inside_a_turn():
    found = []
    for path in sorted((ROOT / "app").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for call in _argon2_calls(tree):
            found.append(path.relative_to(ROOT).as_posix())
            assert _inside_a_turn(tree, call), (
                f"{path.relative_to(ROOT)}:{call.lineno} runs Argon2 outside `with hash_slots.turn()`: its 64 MiB "
                f"would not be counted")
    assert sorted(set(found)) == ["app/core/security.py", "app/core/stand_in_hashes.py"], found
    assert len(found) == 3, found


# ---- an SFTP password sign-in -------------------------------------------------------------------------------------

def test_an_sftp_sign_in_takes_its_turn_before_a_connection_and_is_refused_uncounted_without_one(one_turn,
                                                                                             monkeypatch, capsys):
    """The SFTP server runs beside the web server in one container and checks passwords with the same hasher: its
    sign-in takes a turn from the same turns, before its database session. One that got none within the wait is
    refused (SFTP has no busy answer) without opening a session, so nothing is counted against the account."""
    import paramiko
    import app.sftp.sftp_server as S
    from app.core import deployment_profile
    monkeypatch.setattr(deployment_profile, "sftp_closed", lambda: False)
    monkeypatch.setattr(H, "THREAD_WAIT_SECONDS", 0.2)
    opened = []

    def no_session():
        opened.append(True)
        raise AssertionError("a database session was opened by a sign-in that had no turn")

    monkeypatch.setattr(S, "get_db_context", no_session)
    index = one_turn.try_take()
    try:
        started = time.monotonic()
        assert S.SFTPServer("203.0.113.9").check_auth_password("alice", "right-password") == paramiko.AUTH_FAILED
        assert time.monotonic() - started < 5
    finally:
        one_turn.give_back(index)
    assert opened == []
    assert "event auth.password.busy" in capsys.readouterr().out


def test_an_sftp_sign_in_holds_its_turn_while_its_session_is_open(one_turn, monkeypatch):
    import contextlib
    import paramiko
    import app.sftp.sftp_server as S
    from app.core import deployment_profile
    monkeypatch.setattr(deployment_profile, "sftp_closed", lambda: False)
    seen = {}

    @contextlib.contextmanager
    def session():
        seen["free_inside"] = one_turn.try_take()
        raise RuntimeError("stop here")
        yield  # pragma: no cover

    monkeypatch.setattr(S, "get_db_context", session)
    assert S.SFTPServer("203.0.113.9").check_auth_password("alice", "right-password") == paramiko.AUTH_FAILED
    assert seen["free_inside"] is None, "the sign-in's session ran without its turn"
    assert one_turn.try_take() == 0, "the turn was not given back after the sign-in"
    one_turn.give_back(0)
