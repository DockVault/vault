"""Password hashes take turns, as many at once as the container's memory leaves room for (app/core/hash_slots.py).

  * the count follows the memory limit and what runs in the container: beside the SFTP server one in 512 MiB (where
    four sign-ins at once got the web server ended) and eight from 958 MiB; eight when nothing can be read;
  * the limit is the container's cgroup (v2 or v1); where it has none, or one above the host's memory, it is what
    the host had free as the vault started plus what the vault used then (read once, and said with the count), and
    the start says when it is less than a vault needs to sign people in;
  * one hash takes PER_HASH_BYTES, the hasher's own memory cost;
  * where the container's own limit leaves room for one beside other work, a hash begins only while its memory and some
    to spare are free; it waits for that within the same wait, and is Busy after it;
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
import types
import uuid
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

WEB, WITH_SFTP, ON_DEMAND = {}, {"VAULT_COMBINED_SFTP": "on"}, {"ADMIN_SURFACE": "on_demand"}


@pytest.mark.parametrize("limit_mib,runs,turns", [
    (200, WEB, 1), (336, WEB, 1), (459, WEB, 1), (460, WEB, 2), (512, WEB, 2), (843, WEB, 7), (844, WEB, 8),
    (384, WITH_SFTP, 1), (512, WITH_SFTP, 1), (573, WITH_SFTP, 1), (574, WITH_SFTP, 2), (957, WITH_SFTP, 7),
    (958, WITH_SFTP, 8), (4096, WITH_SFTP, 8),
    (1024, {**WITH_SFTP, **ON_DEMAND}, 6), (512, {**WITH_SFTP, **ON_DEMAND}, 1),
])
def test_the_turns_follow_the_memory_limit_and_what_runs_in_the_container(limit_mib, runs, turns):
    """Mutations: the SFTP server's memory left out, the administration's, the room for other work: caught."""
    assert H.turns_for(limit_mib * MiB, H.at_rest(runs)) == turns


def test_what_the_vault_uses_at_rest_is_what_the_launcher_started():
    """The web server alone, the SFTP server beside it only where the launcher started one in this container, the
    administration's own process where one may run. The split layout's servers have a container each."""
    assert H.at_rest({}) == H.at_rest({"VAULT_COMBINED_SFTP": "off", "RUN_SFTP": "1"}) == H.WEB_AT_REST_BYTES
    assert H.at_rest(WITH_SFTP) == H.WEB_AT_REST_BYTES + H.SFTP_AT_REST_BYTES == 318 * MiB
    both = {**WITH_SFTP, **ON_DEMAND}
    assert H.at_rest(both) - H.at_rest(WITH_SFTP) == H.ADMIN_AT_REST_BYTES
    assert H.at_rest(both, administration=False) == H.at_rest(WITH_SFTP)


def test_the_launcher_says_so_before_it_starts_a_server(monkeypatch):
    import run_combined
    monkeypatch.setenv("RUN_SFTP", "1")
    monkeypatch.setenv("VAULT_COMBINED_SFTP", "")
    monkeypatch.setenv("ADMIN_SURFACE", "combined")
    run_combined.mark_combined_sftp()
    assert H.at_rest() == H.WEB_AT_REST_BYTES + H.SFTP_AT_REST_BYTES


def test_one_sign_in_is_let_in_however_little_there_is():
    assert H.turns_for(1, H.at_rest({**WITH_SFTP, **ON_DEMAND})) == H.LEAST == 1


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
    assert M.for_the_vault(root) == (336 * MiB, "its container's limit", True)


def test_the_limit_is_the_cgroup_v1_one(tmp_path):
    root = _system(tmp_path, v1=f"{512 * MiB}\n", meminfo=_meminfo(32 * 1024, 30 * 1024))
    assert M.for_the_vault(root) == (512 * MiB, "its container's limit", True)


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
    assert H.turns_for(reading.limit, H.at_rest({})) == 1


def test_a_limit_above_the_hosts_memory_counts_what_is_free(tmp_path):
    root = _system(tmp_path, max=f"{4096 * MiB}\n", meminfo=_meminfo(512, 250),
                   current=f"{150 * MiB}\n", stat="file 0\n")
    assert M.for_the_vault(root).limit == 400 * MiB


def test_a_limit_above_the_hosts_memory_yet_below_what_was_counted_is_the_limit(tmp_path):
    """The host's figures do not add up exactly (the vault's memory and the free memory are read a moment apart): the
    smaller of the container's limit and what was counted."""
    root = _system(tmp_path, max=f"{520 * MiB}\n", meminfo=_meminfo(512, 400),
                   current=f"{150 * MiB}\n", stat="file 0\n")
    assert M.for_the_vault(root) == (520 * MiB, "its container's limit", True)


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


def test_a_file_in_a_tmpfs_is_memory_in_use_and_no_cache(tmp_path):
    """The system counts it among the file cache; it cannot be dropped as that can. Mutation: shmem taken for cache."""
    root = _system(tmp_path, max=f"{512 * MiB}\n", meminfo=_meminfo(32 * 1024, 30 * 1024), current=f"{400 * MiB}\n",
                   stat=f"file {150 * MiB}\nshmem {60 * MiB}\nslab_reclaimable {10 * MiB}\n")
    assert M.vault_in_use(root) == 300 * MiB and M.free_now(root) == 212 * MiB


@pytest.mark.parametrize("files", [
    dict(max=f"{512 * MiB}\n", current=f"{400 * MiB}\n",
         stat=f"file {150 * MiB}\nshmem {60 * MiB}\nfile_dirty {7 * MiB}\nfile_writeback {5 * MiB}\n"),
    dict(v1=f"{512 * MiB}\n", v1_usage=f"{400 * MiB}\n",
         v1_stat=f"cache {9 * MiB}\ndirty {8 * MiB}\nwriteback {1 * MiB}\ntotal_cache {150 * MiB}\n"
                 f"total_shmem {60 * MiB}\ntotal_dirty {7 * MiB}\ntotal_writeback {5 * MiB}\n"),
    dict(v1=f"{512 * MiB}\n", v1_usage=f"{400 * MiB}\n",
         v1_stat=f"cache {150 * MiB}\nshmem {60 * MiB}\ndirty {7 * MiB}\nwriteback {5 * MiB}\n"),
], ids=["v2", "v1", "v1 without totals"])
def test_a_file_that_is_yet_to_be_written_cannot_be_dropped_at_once(tmp_path, files):
    """Whoever takes much at once asks for it that way; for everyone else the system drops it a moment later.
    Mutations: either of the two not counted; both counted for everyone: caught."""
    root = _system(tmp_path, meminfo=_meminfo(32 * 1024, 30 * 1024), **files)
    assert M.vault_in_use(root) == 310 * MiB and M.free_now(root) == 202 * MiB
    assert M.vault_in_use(root, at_once=True) == 322 * MiB and M.left_at_once(root) == 190 * MiB


def test_where_the_system_does_not_say_what_is_yet_to_be_written_nothing_is_added(tmp_path):
    root = _system(tmp_path, max=f"{512 * MiB}\n", current=f"{400 * MiB}\n", stat=f"file {150 * MiB}\n",
                   meminfo=_meminfo(32 * 1024, 30 * 1024))
    assert M.left_at_once(root) == M.free_now(root) == 262 * MiB


def test_what_the_limit_leaves_at_once_is_not_what_the_host_has_free(tmp_path):
    """Beside a database on a small server the host has little free most of the time, and copes: a hash begins there.
    Mutation: the smaller of the two: caught."""
    root = _system(tmp_path, max=f"{512 * MiB}\n", current=f"{310 * MiB}\n", stat="file 0\n",
                   meminfo=_meminfo(1024, 10))
    assert M.left_at_once(root) == 202 * MiB and M.free_now(root) == 10 * MiB
    full = _system(tmp_path / "full", max=f"{512 * MiB}\n", current=f"{520 * MiB}\n", stat="file 0\n")
    assert M.left_at_once(full) == 0
    no_limit = _system(tmp_path / "none", max="max\n", current=f"{310 * MiB}\n", stat="file 0\n",
                       meminfo=_meminfo(1024, 10))
    assert M.left_at_once(no_limit) is None and M.left_at_once(str(tmp_path / "nothing")) is None


def test_what_is_free_now_is_never_more_than_the_host_has(tmp_path):
    root = _system(tmp_path, max=f"{4096 * MiB}\n",
                   meminfo=_meminfo(512, 90), current=f"{200 * MiB}\n", stat="file 0\n")
    assert M.free_now(root) == 90 * MiB
    assert M.free_now(str(tmp_path / "nothing")) is None


def test_whether_a_directory_is_kept_in_memory(tmp_path):
    (tmp_path / "proc" / "self").mkdir(parents=True)
    (tmp_path / "proc" / "self" / "mounts").write_text(
        "overlay / overlay ro 0 0\ntmpfs /tmp tmpfs rw 0 0\n/dev/sda1 /tmp/kept ext4 rw 0 0\n", encoding="ascii")
    root = str(tmp_path)
    assert M.is_memory("/tmp", root) and M.is_memory("/tmp/a", root)
    assert not M.is_memory("/tmp/kept/b", root) and not M.is_memory("/tmpfile", root) and not M.is_memory("/var", root)
    assert not M.is_memory("/tmp", str(tmp_path / "nothing"))


def test_no_free_figure_is_the_hosts_memory(tmp_path):
    root = _system(tmp_path, meminfo=f"MemTotal: {2048 * 1024} kB\n")
    assert M.for_the_vault(root) == (2048 * MiB, "the host's memory", False)


def test_a_cache_read_larger_than_the_usage_is_not_no_usage(tmp_path, monkeypatch):
    """The usage and its cache are two files read one after the other; the cache can have grown between. Then it is
    this process's own memory, not "nothing used", which would have counted the whole host."""
    monkeypatch.setattr(os, "sysconf", lambda name: 4096, raising=False)
    root = _system(tmp_path, meminfo=_meminfo(2048, 1000), current=f"{90 * MiB}\n", stat=f"file {91 * MiB}\n",
                   statm=f"999999 {150 * MiB // 4096} 10 1 0 5 0\n")
    assert M.for_the_vault(root).limit == 1150 * MiB


def test_nothing_read_is_none(tmp_path):
    assert M.for_the_vault(str(tmp_path)) == (None, "nothing that could be read", False)


def test_the_count_is_read_once_and_said_with_the_memory(tmp_path, monkeypatch, capsys):
    root = _system(tmp_path, max=f"{336 * MiB}\n", meminfo=_meminfo(32 * 1024, 30 * 1024))
    reads = []
    real = M.for_the_vault
    monkeypatch.setattr(M, "for_the_vault", lambda: reads.append(1) or real(root))
    monkeypatch.setattr(H, "_turns", None)
    assert H.turns().count == 1 and H.turns().count == 1
    assert capsys.readouterr().out == "", "counting says nothing: importing the application counts"
    H.say_the_count()
    assert reads == [1]
    assert capsys.readouterr().out == ("Password hashes: 1 at once for the 336 MiB this vault may use, counted from "
                                       "its container's limit\n")


@pytest.mark.parametrize("sftp,mib,least", [("off", 240, 284), ("on", 384, 398)])
def test_below_what_a_sign_in_needs_the_start_says_so(tmp_path, monkeypatch, capsys, sftp, mib, least):
    monkeypatch.setenv("VAULT_COMBINED_SFTP", sftp)
    root = _system(tmp_path, max=f"{mib * MiB}\n", meminfo=_meminfo(32 * 1024, 30 * 1024))
    real = M.for_the_vault
    monkeypatch.setattr(M, "for_the_vault", lambda: real(root))
    monkeypatch.setattr(H, "_turns", None)
    H.say_the_count()
    assert capsys.readouterr().out == (
        f"Password hashes: 1 at once for the {mib} MiB this vault may use, less than the about {least} MiB a vault "
        "needs to sign people in, counted from its container's limit. A sign-in may get the web server ended by the "
        "system\n")


@pytest.mark.parametrize("sftp,mib,least,said", [
    ("on", 512, 566, True), ("on", 566, 566, False), ("off", 384, 452, True), ("off", 452, 452, False)])
def test_where_the_administration_would_not_fit_beside_it_the_start_says_so(tmp_path, monkeypatch, capsys, sftp, mib,
                                                                         least, said):
    """People sign in all the same. Mutations: the administration left out; said where it is never opened: caught."""
    monkeypatch.setenv("VAULT_COMBINED_SFTP", sftp)
    root = _system(tmp_path, max=f"{mib * MiB}\n", meminfo=_meminfo(32 * 1024, 30 * 1024))
    real = M.for_the_vault
    monkeypatch.setattr(M, "for_the_vault", lambda: real(root))
    for on in ("on_demand", "combined"):
        monkeypatch.setenv("ADMIN_SURFACE", on)
        monkeypatch.setattr(H, "_turns", None)
        H.say_the_count()
        line = capsys.readouterr().out
        assert (f", less than the about {least} MiB it needs with the administration on demand open, counted" in line
                ) is (said and on == "on_demand"), line
        assert "A sign-in may" not in line
    assert H.least_to_sign_in(administration=True) == least * MiB


def test_a_server_says_the_count_as_it_starts(monkeypatch, capsys):
    from _async_run import run_coroutine
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from app.api import api_server
    from app.core import stand_in_hashes
    monkeypatch.setattr(stand_in_hashes, "prepare", lambda: True)
    monkeypatch.setattr(H, "_turns", H._Turns(2, None, 512 * MiB, how="what the host had free"))
    run_coroutine(api_server._prepare_sign_in_stand_ins())
    assert capsys.readouterr().out.startswith(
        "Password hashes: 2 at once for the 512 MiB this vault may use, counted from what the host had free\n")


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
    monkeypatch.setattr(H, "_server_loop", None)
    index = one_turn.try_take()

    async def on_the_loop():
        H.serving()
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
    monkeypatch.setattr(H, "_server_loop", None)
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


# ---- and only where its memory is free -------------------------------------------------------------------------------

NEEDED = 72 * MiB           # a hash's 64 and 8 to spare, as docs/resource-budgets.md says


class _Memory:
    """What stands in for the reading of what is free: ``free`` as it is now, and how often it was asked."""

    def __init__(self, free):
        self.free, self.asked = free, 0

    def __call__(self):
        self.asked += 1
        return self.free


@pytest.fixture
def memory(monkeypatch):
    """This process with one turn in a container of 512 MiB with the SFTP server in it, all but nothing free."""
    monkeypatch.setenv("VAULT_COMBINED_SFTP", "on")
    monkeypatch.setattr(H, "_turns", H._Turns(1, None, 512 * MiB, True))
    monkeypatch.setattr(H, "FULL_NOTICED_SECONDS", 0.2)
    stands_in = _Memory(NEEDED - 1)
    monkeypatch.setattr(M, "left_at_once", stands_in)
    return stands_in


def _request_waits(wait):
    """The turn of a request that waits at most ``wait`` seconds, and how long it waited."""
    started = time.monotonic()
    index = run_coroutine(H.turns().take_on_the_loop(wait))
    return index, time.monotonic() - started


def test_every_link_download_that_takes_nothing_is_asked_to_end_and_nothing_else():
    """Mutations: one of them only; one that goes on, or a signed-in one, too: caught."""
    from app.core.transfer_admission import IDLE_RECLAIM_SECONDS, TransferAdmission
    gate, now = TransferAdmission(limit=8, max_waiting=8, wait_seconds=5), time.monotonic()

    def download(is_link, stands_for):
        one = gate.register_download(object(), is_link, asyncio.Event())
        one.sending_since = now - stands_for
        return one

    stuck = [download(True, IDLE_RECLAIM_SECONDS + n) for n in (1, 2, 3)]
    others = [download(True, 1), download(False, IDLE_RECLAIM_SECONDS + 1)]
    gate.give_up_the_idle()
    assert all(one.reclaim.is_set() for one in stuck) and not any(one.reclaim.is_set() for one in others)


def test_a_hash_waits_until_its_memory_is_free(memory):
    """A thread's and a request's alike. Mutations: the look left out; the spare left out: caught."""
    for take in (lambda: H.turns().take(10), lambda: _request_waits(10)[0]):
        memory.free = NEEDED - 1
        threading.Timer(0.3, setattr, (memory, "free", NEEDED)).start()
        started = time.monotonic()
        assert take() == 0
        assert 0.25 <= time.monotonic() - started < 5
        H.turns().give_back(0)


def test_one_whose_memory_does_not_come_is_busy_at_the_end_of_its_wait_and_holds_nothing(memory):
    """The wait is one, for the turn and for the memory. Mutations: a wait of its own for the memory; the turn kept
    while it waits; the log told of a turn that did not come: caught."""
    started = time.monotonic()
    with pytest.raises(H.Busy) as busy:
        _request_waits(0.4)
    assert 0.35 <= time.monotonic() - started < 5
    assert busy.value.status_code == 503 and busy.value.short_of == H.NO_ROOM
    assert H.turns().running() == 0 and not H.turns()._line
    with pytest.raises(H.Busy) as busy:
        H.turns().take(0)
    assert busy.value.short_of == H.NO_ROOM
    memory.free = NEEDED
    assert _request_waits(5)[0] == 0
    with pytest.raises(H.Busy) as busy:
        H.turns().take(0)
    assert busy.value.short_of is None, "there was room again; this one lacked a turn"


def test_a_wait_that_only_lacked_a_turn_does_not_speak_of_memory(memory):
    memory.free = NEEDED
    index = H.turns().try_take()
    with pytest.raises(H.Busy) as busy:
        H.turns().take(0.1)
    assert busy.value.short_of is None
    H.turns().give_back(index)


@pytest.mark.parametrize("limit_mib,own", [(None, False), (512, False), (509, True)])
def test_without_a_limit_of_its_own_or_with_a_small_one_a_hash_does_not_wait_for_memory(memory, monkeypatch, limit_mib,
                                                                                        own):
    """In a container that may never have so much free nobody could sign in. Mutations: either of the two: caught."""
    monkeypatch.setattr(H, "_turns", H._Turns(1, None, limit_mib and limit_mib * MiB, own))
    assert H.turns().try_take() == 0 and memory.asked == 0


def test_where_what_is_free_cannot_be_read_a_hash_does_not_wait_for_it(memory):
    memory.free = None
    assert H.turns().try_take() == 0 and memory.asked == 1


def test_a_hash_of_the_start_does_not_wait_for_memory(memory):
    """A server that never starts is worse. Mutation: asked there too: this test never ends, or fails at its limit."""
    taken = []
    thread = threading.Thread(target=lambda: taken.append(H.turns().take(None)), daemon=True)
    thread.start()
    thread.join(10)
    assert taken == [0]


def test_two_at_once_need_the_memory_of_two(memory, monkeypatch):
    """One that has just begun has not taken its memory yet, so what is read as free is not free. Mutation: the others
    that run not counted: caught."""
    monkeypatch.setattr(H, "_turns", H._Turns(2, None, 700 * MiB, True))
    memory.free = NEEDED + H.PER_HASH_BYTES - 1
    first = H.turns().try_take()
    assert first is not None, "alone it fits"
    assert H.turns().try_take() is None
    memory.free += 1
    time.sleep(H.FULL_FOR_SECONDS * 1.5)
    assert H.turns().try_take() is not None


@_flock
def test_a_hash_of_another_process_counts_as_well(memory, monkeypatch, tmp_path):
    """Mutation: only this process's own counted: caught."""
    directory = tmp_path / "turns"
    directory.mkdir(mode=0o700)
    here, other = (H._Turns(2, str(directory), 700 * MiB, True) for _ in range(2))      # a file description each
    memory.free = NEEDED
    index = other.try_take()
    assert index is not None and here.try_take() is None
    other.give_back(index)
    time.sleep(H.FULL_FOR_SECONDS * 1.5)
    assert here.try_take() is not None
    assert other.try_take() is None, "the look at the other's turns left none of them locked, and none open"


@_flock
def test_one_that_waits_for_memory_keeps_no_turn_from_another_process(memory, tmp_path):
    """Mutation: its lock file kept: caught."""
    directory = tmp_path / "turns"
    directory.mkdir(mode=0o700)
    here, other = (H._Turns(1, str(directory), 512 * MiB, True) for _ in range(2))
    assert here.try_take() is None
    memory.free = NEEDED
    assert other.try_take() == 0


def test_what_is_free_is_not_read_at_every_look(memory):
    with pytest.raises(H.Busy):
        H.turns().take(H.FULL_FOR_SECONDS * 3.5)
    assert 2 <= memory.asked <= 5


def test_the_log_says_once_that_sign_ins_wait_for_memory(memory, monkeypatch, capsys):
    """Not for a moment's wait, and not again within FULL_SAID_EVERY_SECONDS. Mutations: at once; every time: caught."""
    with pytest.raises(H.Busy):
        H.turns().take(0.1)
    assert capsys.readouterr().out == ""
    for _ in range(2):
        with pytest.raises(H.Busy):
            H.turns().take(0.5)
    said = capsys.readouterr().out
    assert said.count("Sign-ins wait") == 1 and "give the container more memory" in said and "512 MiB" in said
    monkeypatch.setattr(H, "FULL_SAID_EVERY_SECONDS", 0.0)
    with pytest.raises(H.Busy):
        H.turns().take(0.5)
    assert "Sign-ins wait" in capsys.readouterr().out


@pytest.fixture
def clock(memory, monkeypatch):
    """The turns' own clock, which stands still: ``asks(seconds)`` lets it go on, somebody asking for a turn all the
    while, and says after how many seconds one began (None: none did)."""
    now = types.SimpleNamespace(is_=10_000.0)
    monkeypatch.setattr(H, "time", types.SimpleNamespace(monotonic=lambda: now.is_))
    monkeypatch.setattr(H, "FULL_NOTICED_SECONDS", 1.0)

    def asks(seconds, asking=True):
        for tenth in range(int(seconds * 10) + 1):
            if asking and H.turns().try_take() is not None:
                H.turns().give_back(0)
                return tenth / 10
            now.is_ += 0.1
        return None
    return asks


def test_a_container_that_stays_full_does_not_keep_people_out_for_good(memory, clock, capsys):
    """After five minutes in which none began one does, the log says so, and the next one after five more. Mutations:
    never; the minutes not counted anew; not said: caught."""
    assert clock(299) is None
    assert "No password check has begun" not in capsys.readouterr().out
    assert 0 <= clock(2) <= 1.1
    said = capsys.readouterr().out
    assert said.count("No password check has begun for 5 minutes") == 1 and "512 MiB" in said and "restarts" in said
    assert clock(299) is None
    assert 0 <= clock(2) <= 1.1


def test_one_that_begins_with_room_begins_the_five_minutes_anew(memory, clock):
    """Mutation: only one let in without room does: caught."""
    assert clock(200) is None
    memory.free = NEEDED
    assert clock(1) == 0
    memory.free = NEEDED - 1
    assert clock(299) is None
    assert 0 <= clock(2) <= 1.1


def test_a_wait_of_long_ago_lets_nobody_into_a_container_that_is_full_for_a_moment(memory, clock):
    """Whoever begins without room found none for some seconds. Mutation: at the first look: caught."""
    assert clock(3) is None
    clock(1000, asking=False)
    assert 4.9 <= clock(10) <= 5.2


def test_a_turn_that_others_have_is_no_full_container(memory, clock):
    """Mutation: every wait counts: caught."""
    memory.free = NEEDED
    held = H.turns().try_take()
    assert H.turns()._none_since is None and clock(400) is None and H.turns()._none_since is None
    H.turns().give_back(held)


def test_while_one_waits_for_memory_idle_link_downloads_are_asked_to_end(memory, monkeypatch):
    """On the server's loop, once it has waited for a moment, and the thing asked is the transfers' own. Mutation: at
    once, as one that waits for a tenth of a second would end them: caught."""
    from app.api import api_server
    assert H.make_room == api_server.transfer_admission.give_up_the_idle
    asked = []
    monkeypatch.setattr(H, "make_room", lambda: asked.append(asyncio.get_running_loop()))

    async def server():
        H.serving()
        with pytest.raises(H.Busy):
            await H.turns().take_on_the_loop(0.1)
        await asyncio.sleep(0)
        assert asked == []
        with pytest.raises(H.Busy):
            await H.turns().take_on_the_loop(0.6)
        await asyncio.sleep(0)
        assert asked and set(asked) == {asyncio.get_running_loop()}

    run_coroutine(server())


# ---- in the order asked ----------------------------------------------------------------------------------------------

def _stream(hashing, threads):
    """``threads`` threads that hash one after another until ``hashing`` is cleared; each then waits for its next."""
    def body():
        while hashing.is_set():
            with H.turn():
                time.sleep(0.01)
    running = [threading.Thread(target=body, daemon=True) for _ in range(threads)]
    for t in running:
        t.start()
    return running


def test_a_sign_in_is_not_kept_waiting_by_a_stream_of_other_hashes(one_turn, monkeypatch):
    """A person checking a vault's password again and again kept sign-ins from their turn: each thread took the next
    turn the moment one was given back, and a request only looked every 20 ms. Now a request stands in the same line
    and gets its turn after those that came before it."""
    monkeypatch.setattr(H, "REQUEST_WAIT_SECONDS", 5)
    hashing = threading.Event()
    hashing.set()
    running = _stream(hashing, 4)
    waits = []

    async def sign_ins():
        for _ in range(20):
            dependency = H.take_for_request()
            started = time.monotonic()
            await dependency.__anext__()
            waits.append(time.monotonic() - started)
            with pytest.raises(StopAsyncIteration):
                await dependency.__anext__()

    try:
        run_coroutine(sign_ins(), timeout=60)
    finally:
        hashing.clear()
        for t in running:
            t.join(10)
    assert len(waits) == 20
    # At most the four threads' hashes of 10 ms before each; generous for a slow machine.
    assert sorted(waits)[10] < 0.5 and max(waits) < 2, waits


def test_the_turns_are_given_in_the_order_they_were_asked_for(one_turn):
    index = one_turn.try_take()
    order, waiting = [], []
    for n in range(5):
        def body(n=n):
            taken = one_turn.take(30)
            order.append(n)
            one_turn.give_back(taken)
        t = threading.Thread(target=body)
        t.start()
        waiting.append(t)
        deadline = time.monotonic() + 10
        while len(one_turn._line) <= n and time.monotonic() < deadline:
            time.sleep(0.001)
    assert one_turn.try_take() is None
    one_turn.give_back(index)
    for t in waiting:
        t.join(30)
    assert order == [0, 1, 2, 3, 4]


def test_a_free_turn_goes_to_the_line_before_one_that_just_came(one_turn):
    waiter = one_turn.join(lambda: None)
    assert one_turn.try_take() is None, "a turn was taken past one that waits"
    index = one_turn.look(waiter)
    assert index == 0 and not one_turn._line
    one_turn.give_back(index)


def test_one_that_leaves_the_line_wakes_the_next(one_turn):
    woken = []
    first, second = one_turn.join(lambda: woken.append("first")), one_turn.join(lambda: woken.append("second"))
    one_turn.leave(first)
    assert woken == ["second"]
    assert one_turn.look(second) == 0
    one_turn.give_back(0)


def test_a_waiter_on_a_loop_that_ended_does_not_break_giving_back(one_turn):
    index = one_turn.try_take()

    def its_loop_is_closed():
        raise RuntimeError("Event loop is closed")

    one_turn.join(its_loop_is_closed)
    one_turn.give_back(index)
    assert not one_turn._held


def test_the_first_turn_is_taken_last():
    """The SFTP server, where the web server has several turns, takes the first only: the web server looks at it last,
    so it is free for SFTP while another is."""
    turns = H._Turns(3, None)
    assert [turns.try_take() for _ in range(4)] == [2, 1, 0, None]


@_flock
def test_another_process_gets_a_turn_this_one_takes_again_and_again(tmp_path, monkeypatch):
    """Between processes there is no line: one that always has somebody waiting would take its turn back each time
    before another process looks. It leaves it free for a moment now and then."""
    directory = tmp_path / "turns"
    directory.mkdir(mode=0o700)
    mine = H._Turns(1, str(directory))
    monkeypatch.setattr(H, "_turns", mine)
    hashing = threading.Event()
    hashing.set()
    running = _stream(hashing, 3)
    script = textwrap.dedent(f"""
        import sys, time
        sys.path.insert(0, {str(ROOT)!r})
        from app.core import hash_slots as H
        other = H._Turns(1, {str(directory)!r})
        started = time.monotonic()
        for _ in range(10):
            other.give_back(other.take(10))
        print("got ten in", time.monotonic() - started)
    """)
    try:
        run = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=120)
    finally:
        hashing.clear()
        for t in running:
            t.join(10)
    assert run.stdout.startswith("got ten in"), run.stderr[-2000:]
    assert float(run.stdout.split()[-1]) < 10, run.stdout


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


# ---- those that set a password for something they make -------------------------------------------------------------

def _setting_line(monkeypatch, wait=5.0):
    monkeypatch.setattr(H, "_setting", asyncio.Semaphore(1))
    monkeypatch.setattr(H, "SETTING_WAIT_SECONDS", wait)


async def _one(dependency, name, order, hold=0.0):
    taken = dependency()
    await taken.__anext__()
    order.append(name)
    await asyncio.sleep(hold)
    with pytest.raises(StopAsyncIteration):
        await taken.__anext__()


def test_thirty_accounts_made_at_once_put_one_of_them_before_a_sign_in(one_turn, monkeypatch):
    """Those that make them wait in a line of their own, one of them in the line of the turns: a sign-in that comes
    after all thirty has its turn after two, the one that runs and the one before it. All thirty get theirs."""
    _setting_line(monkeypatch)

    async def run():
        order = []
        making = [asyncio.create_task(_one(H.take_to_set_for_request, f"account {n}", order, 0.01)) for n in range(30)]
        await asyncio.sleep(0.005)
        signing_in = asyncio.create_task(_one(H.take_for_request, "sign-in", order))
        await asyncio.gather(signing_in, *making)
        return order

    order = run_coroutine(run())
    assert order.index("sign-in") <= 2, order
    assert [o for o in order if o != "sign-in"] == [f"account {n}" for n in range(30)]
    assert one_turn.try_take() == 0


def test_one_that_has_its_turn_lets_the_next_into_the_line(monkeypatch):
    """Where more than one hash may be made at a time, two people who set a password have theirs together."""
    turns = H._Turns(2, None)
    monkeypatch.setattr(H, "_turns", turns)
    _setting_line(monkeypatch, wait=0.5)

    async def run():
        order = []
        await asyncio.gather(*(_one(H.take_to_set_for_request, n, order, hold=1.0) for n in range(2)))
        return order

    assert run_coroutine(run()) == [0, 1]           # the second would be busy, waiting for the first to end


def test_one_that_sets_a_password_waits_as_long_as_a_sign_in():
    from app.core import auth_offload
    assert H.SETTING_WAIT_SECONDS == auth_offload.SLOT_ACQUIRE_TIMEOUT_SECONDS


def test_one_that_sets_a_password_and_gets_no_turn_is_busy_and_leaves_both_lines(one_turn, monkeypatch):
    _setting_line(monkeypatch, wait=0.1)
    monkeypatch.setattr(H, "REQUEST_WAIT_SECONDS", 1.5)
    index = one_turn.try_take()

    async def run():
        first = asyncio.create_task(H.take_to_set_for_request().__anext__())
        await asyncio.sleep(0.02)
        started = time.monotonic()
        with pytest.raises(H.Busy) as behind:           # the first still waits for its turn
            await H.take_to_set_for_request().__anext__()
        waited = time.monotonic() - started
        with pytest.raises(H.Busy):
            await first
        gone = asyncio.create_task(H.take_to_set_for_request().__anext__())
        await asyncio.sleep(0.02)
        gone.cancel()                                   # its client went away
        with pytest.raises(asyncio.CancelledError):
            await gone
        one_turn.give_back(index)
        order = []
        await _one(H.take_to_set_for_request, "the next", order)
        return waited, str(behind.value.detail), order

    waited, _said, order = run_coroutine(run())
    assert 0.05 <= waited < 1.2                         # its own wait, not the one for a turn
    assert order == ["the next"]
    assert one_turn.try_take() == 0


# ---- a password nobody knows ---------------------------------------------------------------------------------------

def test_a_password_nobody_knows_is_stored_as_every_password_is_and_made_without_a_turn(one_turn):
    from app.core import security, stand_in_hashes
    index = one_turn.try_take()
    try:
        made = {security.hash_nobody_knows() for _ in range(50)}        # none is free: a hash would wait
    finally:
        one_turn.give_back(index)
    assert len(made) == 50
    real = security.hash_password("a password")
    for stored in made:
        assert stand_in_hashes.parameter_set(stored) == stand_in_hashes.CURRENT
        assert [len(part) for part in stored.split("$")] == [len(part) for part in real.split("$")]
        assert not security.password_needs_upward_rehash(stored)
    stored = made.pop()
    assert security.password_matches("a password", stored) is False     # a refusal, not "could not be told"
    assert security.password_matches("", stored) is False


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

# Every name the vault takes from argon2, and where: a new import (another name, another module, the low-level
# functions taken one by one, a second hasher's class) fails here and is looked at, rather than passing unseen.
_ARGON2_IMPORTS = {
    ("app/core/security.py", "argon2", ("PasswordHasher", "extract_parameters")),
    ("app/core/security.py", "argon2.exceptions", ("InvalidHash", "VerifyMismatchError")),
    ("app/core/stand_in_hashes.py", "argon2", ("Type", "low_level")),
}
# Calls on the hasher that hash nothing.
_ARGON2_CHEAP = {("password_hasher", "check_needs_rehash")}


def _argon2_imports(tree, where):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] == "argon2":
                    yield where, alias.name, (alias.asname or "",)
        elif isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "argon2":
            yield where, node.module, tuple(sorted(a.name + (f" as {a.asname}" if a.asname else "")
                                                   for a in node.names))


def test_the_vault_takes_from_argon2_only_what_its_turns_count():
    found = set()
    for path in sorted((ROOT / "app").rglob("*.py")):
        found |= set(_argon2_imports(ast.parse(path.read_text(encoding="utf-8")), path.relative_to(ROOT).as_posix()))
    assert found == _ARGON2_IMPORTS


def _argon2_calls(tree):
    """Every call that makes a hasher, or hashes through the hasher or argon2's low-level functions."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id == "PasswordHasher":
            yield node
        elif (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
              and func.value.id in ("password_hasher", "low_level") and (func.value.id, func.attr) not in _ARGON2_CHEAP):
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
    """The one hasher is made once, at the import of app/core/security.py; every hash through it or through the
    low-level functions runs inside ``with hash_slots.turn()``."""
    found, made = [], []
    for path in sorted((ROOT / "app").rglob("*.py")):
        where = path.relative_to(ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        module_level = {id(node.value) for node in tree.body if isinstance(node, ast.Assign)}
        for call in _argon2_calls(tree):
            if isinstance(call.func, ast.Name):
                made.append((where, id(call) in module_level))
                continue
            found.append(where)
            assert _inside_a_turn(tree, call), (
                f"{where}:{call.lineno} runs Argon2 outside `with hash_slots.turn()`: its 64 MiB would not be counted")
    assert made == [("app/core/security.py", True)], made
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


# ---- a request's turn, given back or kept --------------------------------------------------------------------------

def test_a_sign_ins_turn_is_given_back_as_its_first_hash_ends(one_turn):
    """take_for_request gives the request's turn back as the first hash run on it ends: what a sign-in does after its
    check (its database writes, its session) holds no turn, and a later hash of the request takes one of its own."""
    async def request():
        dependency = H.take_for_request()
        await dependency.__anext__()
        try:
            with H.turn():
                during = one_turn.try_take()
            after = one_turn.try_take()
            if after is not None:
                one_turn.give_back(after)
            return during, after
        finally:
            with pytest.raises(StopAsyncIteration):
                await dependency.__anext__()

    assert run_coroutine(request()) == (None, 0)


def test_a_kept_turn_carries_every_hash_of_the_request_on_the_servers_loop(one_turn, monkeypatch):
    """keep_for_request keeps the turn to the request's end: a step-up that spent a code, then checks the password,
    is never refused between the two, even on the server's own loop with the only turn."""
    monkeypatch.setattr(H, "_server_loop", None)

    async def request():
        H.serving()
        dependency = H.keep_for_request()
        await dependency.__anext__()
        try:
            for _ in range(3):
                with H.turn():
                    pass
            return one_turn.try_take()
        finally:
            with pytest.raises(StopAsyncIteration):
                await dependency.__anext__()

    assert run_coroutine(request()) is None
    assert one_turn.try_take() == 0, "the kept turn was not given back as the request ended"
    one_turn.give_back(0)


def test_a_rehash_with_no_turn_free_is_left_to_the_next_sign_in(one_turn, monkeypatch):
    """The upward rehash after a sign-in's check runs while the sign-in holds the account's turn: with no hash turn
    free at once it is not made, and the sign-in does not wait for it."""
    from types import SimpleNamespace
    from app.core import password_rehash, security
    monkeypatch.setattr(H, "THREAD_WAIT_SECONDS", 60)
    monkeypatch.setattr(security, "password_needs_upward_rehash", lambda stored: True)
    index = one_turn.try_take()
    try:
        started = time.monotonic()
        account = SimpleNamespace(id="an-account", password_hash="$argon2id$v=19$m=1024,t=1,p=1$c2FsdA$aGFzaA")
        assert password_rehash.rehash_upward(None, account, "the password") is False
        assert time.monotonic() - started < 30, "it waited for a turn"
    finally:
        one_turn.give_back(index)


def test_on_a_loop_that_is_not_the_servers_a_hash_waits_as_a_thread_does(one_turn, monkeypatch):
    monkeypatch.setattr(H, "_server_loop", None)

    async def the_servers():
        H.serving()

    async def another():
        with H.turn():
            return "hashed"

    run_coroutine(the_servers())
    index = one_turn.try_take()
    threading.Timer(0.3, one_turn.give_back, args=(index,)).start()
    assert run_coroutine(another()) == "hashed"


def test_a_hash_handed_off_never_waits_behind_the_event_loops_shared_threads():
    """The shared threads run every synchronous route, and one may wait there up to the pool's timeout for a
    database connection the handing request holds. A hash's hand-off runs on threads of its own."""
    import anyio.to_thread
    from starlette.concurrency import run_in_threadpool

    async def scene():
        anyio.to_thread.current_default_thread_limiter().total_tokens = 1
        release = threading.Event()
        blocker = asyncio.create_task(run_in_threadpool(release.wait, 10))
        await asyncio.sleep(0.1)
        try:
            return await asyncio.wait_for(H.off_the_loop(lambda: threading.current_thread().name), timeout=3)
        finally:
            release.set()
            await blocker

    assert run_coroutine(scene()).startswith("hash-hand-off")


def _handing_off_until_told(gate, fewer: int = 0):
    """As many hand-offs as may run or wait at once (``fewer`` less), held at ``gate``."""
    return [asyncio.create_task(H.off_the_loop(gate.wait, 30)) for _ in range(H.HAND_OFFS_AT_MOST - fewer)]


def test_a_cancelled_request_waits_for_the_thread_that_uses_its_session():
    """The check a request handed over uses the request's database session, which the request closes as it ends: a
    cancelled one waits for the thread's end first. Mutation: the hand-off awaited as it is: caught."""
    from app.core.auth_offload import run_offloaded

    async def scene(hand_off):
        begun, go_on, ended = threading.Event(), threading.Event(), []

        def check():
            begun.set()
            go_on.wait(30)
            ended.append(True)
        request = asyncio.create_task(hand_off(check))
        while not begun.is_set():
            await asyncio.sleep(0.005)
        request.cancel()
        done, _ = await asyncio.wait({request}, timeout=0.2)
        early = bool(done)
        go_on.set()
        with pytest.raises(asyncio.CancelledError):
            await request
        return early, ended

    for hand_off in (H.off_the_loop, run_offloaded):
        assert run_coroutine(scene(hand_off)) == (False, [True]), hand_off


def test_a_cancelled_requests_check_that_no_thread_took_is_not_run_and_leaves_its_place(monkeypatch):
    monkeypatch.setattr(H, "HAND_OFFS_AT_MOST", H.HAND_OFF_THREADS + 1)
    ran = []

    async def scene():
        gate = threading.Event()
        held = _handing_off_until_told(gate, fewer=1)   # one place left, and every thread taken
        last = asyncio.create_task(H.off_the_loop(ran.append, "cancelled"))
        await asyncio.sleep(0.05)
        last.cancel()
        done, _ = await asyncio.wait({last}, timeout=5)
        waited_for_the_others = not done
        before = H._handed
        gate.set()
        await asyncio.gather(*held, return_exceptions=True)
        return waited_for_the_others, before, last.cancelled()

    waited, before, cancelled = run_coroutine(scene())
    assert (waited, cancelled, ran) == (False, True, []) and before < H.HAND_OFFS_AT_MOST
    deadline = time.monotonic() + 5
    while H._handed and time.monotonic() < deadline:
        time.sleep(0.01)
    assert H._handed == 0


def test_a_request_cancelled_at_the_head_of_the_line_lets_the_next_one_look():
    """The first in line alone looks for a free turn: gone, it wakes the next at once."""
    owner = H._Turns(1, None)

    async def scene():
        index = await owner.take_on_the_loop(5)
        first = asyncio.create_task(owner.take_on_the_loop(30))
        await asyncio.sleep(0.02)
        second = asyncio.create_task(owner.take_on_the_loop(30))
        await asyncio.sleep(0.02)
        assert len(owner._line) == 2
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        assert len(owner._line) == 1
        owner.give_back(index)
        got = await asyncio.wait_for(second, 5)
        owner.give_back(got)
        return got, len(owner._line)

    assert run_coroutine(scene()) == (0, 0)


def test_one_hand_off_too_many_waits_for_a_place_and_is_refused_when_none_comes(monkeypatch):
    """Each request that hands a hash to a thread holds a database connection, so as many as may wait do. One more was
    busy at once: the uploads of a few people into vaults with a password failed, each chunk being such a request. It
    waits in line for a place now, and is busy when none comes, with nothing checked and nothing spent."""
    monkeypatch.setattr(H, "PLACE_WAIT_SECONDS", 0.3)
    ran = []

    async def scene():
        gate = threading.Event()
        held = _handing_off_until_told(gate)
        await asyncio.sleep(0.05)
        started = time.monotonic()
        try:
            with pytest.raises(H.Busy) as refused:
                await H.off_the_loop(ran.append, "one more")
            waited = time.monotonic() - started
            assert not H._place_line
        finally:
            gate.set()
            await asyncio.gather(*held)
        assert await H.off_the_loop(lambda: "again") == "again"
        return waited, refused.value

    waited, refused = run_coroutine(scene(), timeout=60)
    assert ran == [] and 0.25 < waited < 5
    assert refused.status_code == 503 and refused.short_of == (
        "8 checks handed to the password hashes' threads already ran or waited for one")
    assert H._handed == 0


def test_those_in_line_for_a_place_get_one_in_the_order_they_came_holding_no_connection(monkeypatch):
    """A vault's check lets its connection go before it waits, never when a place is free; however many wait so.
    Mutations: the line refused as before; the last come served first; the connection kept: caught."""
    ran, let_go = [], []

    async def scene():
        gate = threading.Event()
        held = _handing_off_until_told(gate, fewer=1)
        await H.off_the_loop_letting_go(lambda: let_go.append("free"), ran.append, "free")
        held += [asyncio.create_task(H.off_the_loop(gate.wait, 30))]
        await asyncio.sleep(0.05)
        line = []
        for n in range(30):
            line.append(asyncio.create_task(H.off_the_loop_letting_go(lambda n=n: let_go.append(n), ran.append, n)))
            await asyncio.sleep(0)
        await asyncio.sleep(0.05)
        in_line, before = len(H._place_line), list(ran)
        gate.set()
        await asyncio.gather(*held, *line)
        return in_line, before

    came, given, real = [], [], H._InLine

    class Seen(real):
        __slots__ = ()

        def __init__(self, holds):
            super().__init__(holds)
            came.append(self)

        @property
        def given(self):
            return real.given.__get__(self)

        @given.setter
        def given(self, value):
            real.given.__set__(self, value)
            if value:
                given.append(self)
    monkeypatch.setattr(H, "_InLine", Seen)
    in_line, before = run_coroutine(scene(), timeout=60)
    assert in_line == 30 and before == ["free"]
    assert let_go == list(range(30)) and sorted(ran[1:]) == list(range(30))
    assert given == came                                        # first come, first served
    assert H._handed == 0 and not H._place_line


def test_only_a_few_wait_for_a_place_while_they_hold_a_connection(monkeypatch):
    """A burst at a link's password (anyone's) must not take the connections left for everyone else."""
    monkeypatch.setattr(H, "PLACE_WAIT_SECONDS", 20)

    async def scene():
        gate = threading.Event()
        held = _handing_off_until_told(gate)
        await asyncio.sleep(0.05)
        waiting = [asyncio.create_task(H.off_the_loop(lambda: "in")) for _ in range(H.HOLDING_IN_LINE_AT_MOST)]
        await asyncio.sleep(0.05)
        started = time.monotonic()
        try:
            with pytest.raises(H.Busy):
                await H.off_the_loop(lambda: "one more")
            at_once = time.monotonic() - started < 1
            vault = asyncio.create_task(H.off_the_loop_letting_go(lambda: None, lambda: "vault"))
            await asyncio.sleep(0.05)
            assert not vault.done()
        finally:
            gate.set()
        return at_once, await asyncio.gather(*waiting), await vault, await asyncio.gather(*held) and None

    at_once, waiting, vault, _ = run_coroutine(scene(), timeout=60)
    assert at_once and waiting == ["in"] * H.HOLDING_IN_LINE_AT_MOST and vault == "vault" and H._handed == 0


def test_the_checks_hold_no_more_connections_than_the_pool_keeps_for_them():
    """Those in a place and those in line that keep theirs; and a place for every turn there can be."""
    from app.core import database
    assert H.HAND_OFFS_AT_MOST + H.HOLDING_IN_LINE_AT_MOST <= database.LOOP_RESERVE
    assert H.HAND_OFFS_AT_MOST == H.HAND_OFF_THREADS == H.MOST


def test_a_place_given_just_as_the_wait_for_it_ends_is_used_and_not_lost(monkeypatch):
    """Mutation: the end of the wait answered busy without a look at the place: caught (the place is lost)."""
    monkeypatch.setattr(H, "HAND_OFFS_AT_MOST", 1)

    async def ended_as_it_came(waiting, _most):
        waiting.close()
        H._one_fewer(True)                          # the place comes to it, and then its wait ends
        raise asyncio.TimeoutError

    async def scene():
        gate = threading.Event()
        held = asyncio.create_task(H.off_the_loop(gate.wait, 30))
        await asyncio.sleep(0.05)
        with monkeypatch.context() as at_the_end:
            at_the_end.setattr(asyncio, "wait_for", ended_as_it_came)
            got = asyncio.create_task(H.off_the_loop(lambda: "in"))
            await asyncio.sleep(0.2)
        with H._hand_offs_lock:
            H._handed += 1                          # the place given above by hand
        gate.set()
        await held
        return await got

    assert run_coroutine(scene(), timeout=60) == "in"
    assert H._handed == 0 and not H._place_line


def test_a_place_passes_over_a_request_whose_event_loop_has_ended():
    async def in_line():
        return H._InLine(holds=True)
    gone = run_coroutine(in_line())         # its loop ended with the coroutine
    assert gone.loop.is_closed()
    with H._hand_offs_lock:
        H._handed += 1
        H._place_line.append(gone)
    try:
        H._one_fewer(True)
        assert not gone.given and H._handed == 0 and not H._place_line
    finally:
        H._handed = 0
        H._place_line.clear()


def test_checks_into_vaults_never_take_the_places_kept_for_those_that_are_not_asked_again(monkeypatch):
    """People uploading into vaults with a password fill their places and a line behind them; a stranger's check of an
    upload link's password still has a place at once. Mutations: no place kept; a place given back to a vault's check
    where only a kept one is free: caught."""
    monkeypatch.setattr(H, "PLACE_WAIT_SECONDS", 20)

    async def scene():
        gate, ran = threading.Event(), []

        def vaults():
            return asyncio.create_task(H.off_the_loop_letting_go(lambda: None, gate.wait, 30))
        uploads = [vaults() for _ in range(H.HAND_OFFS_AT_MOST + 4)]
        await asyncio.sleep(0.05)
        taken, in_line = H._handed, len(H._place_line)
        try:
            for n in range(3):                      # one after another, and the place it gives back stays kept
                await asyncio.wait_for(H.off_the_loop(ran.append, n), 5)
                await asyncio.sleep(0.05)
                assert len(H._place_line) == in_line
        finally:
            gate.set()
            await asyncio.gather(*uploads)
        return taken, in_line, ran

    taken, in_line, ran = run_coroutine(scene(), timeout=60)
    assert taken == H.HAND_OFFS_AT_MOST - H.PLACES_KEPT and in_line == 4 + H.PLACES_KEPT and ran == [0, 1, 2]
    assert (H._handed, H._handed_letting_go, len(H._place_line)) == (0, 0, 0)


def test_a_request_cancelled_in_line_leaves_it_and_gives_a_place_it_was_given_to_the_next(monkeypatch):
    """Mutations: the place kept by the one that went; its spot in the line kept: caught."""
    monkeypatch.setattr(H, "HAND_OFFS_AT_MOST", 1)
    monkeypatch.setattr(H, "HOLDING_IN_LINE_AT_MOST", 3)

    async def scene():
        gate = threading.Event()
        held = asyncio.create_task(H.off_the_loop(gate.wait, 30))
        await asyncio.sleep(0.05)
        gone, given, after = (asyncio.create_task(H.off_the_loop(lambda n=n: n)) for n in ("gone", "given", "after"))
        await asyncio.sleep(0.05)
        gone.cancel()
        with pytest.raises(asyncio.CancelledError):
            await gone
        assert len(H._place_line) == 2
        given.cancel()                              # on its way out when the place comes to it
        H._one_fewer(True)
        with pytest.raises(asyncio.CancelledError):
            await given
        got = await asyncio.wait_for(after, 5)
        with H._hand_offs_lock:
            H._handed += 1                          # the place given back above by hand
        gate.set()
        await held
        return got

    assert run_coroutine(scene(), timeout=60) == "after"
    assert H._handed == 0 and not H._place_line


def test_a_vaults_check_gives_its_connection_back_before_it_waits_in_line(monkeypatch):
    from app.api import api_server

    class Db:
        new, dirty, deleted = (), (), ()
        ended = 0

        def rollback(self):
            Db.ended += 1

    async def letting_go(let_go, fn, *args):
        let_go()
        return fn(*args)
    monkeypatch.setattr(H, "off_the_loop_letting_go", letting_go)
    db = Db()
    assert run_coroutine(api_server._admitted_off_the_loop(db, lambda a: a, "in")) == "in" and Db.ended == 1
    service = type("Service", (), {"db": db, "get_vault": staticmethod(lambda *a, **k: a)})()
    opened = api_server._off_the_loop(service).get_vault("vault", "person", "its password")
    assert run_coroutine(opened)[0] == "vault" and Db.ended == 2
    with open(api_server.__file__, encoding="utf-8") as source:
        assert "_hash_off_the_loop(_admitted" not in source.read()      # the uploads' own checks of the vault
    db.dirty = ("a change nothing has written yet",)            # kept: it waits as one that holds its connection
    monkeypatch.setattr(H, "off_the_loop_letting_go", None)
    assert run_coroutine(api_server._admitted_off_the_loop(db, lambda a: a, "in")) == "in" and Db.ended == 2


def test_a_request_that_holds_its_turn_is_never_refused_a_thread_nor_waits_behind_those_without(monkeypatch):
    """It would wait for threads that wait for the very turn it holds."""
    monkeypatch.setattr(H, "_turns", H._Turns(1, None))

    async def scene():
        gate = threading.Event()
        dependency = H.keep_for_request()
        held = _handing_off_until_told(gate)
        await asyncio.sleep(0.05)
        await dependency.__anext__()
        try:
            return await asyncio.wait_for(H.off_the_loop(lambda: "hashed"), timeout=5)
        finally:
            gate.set()
            await asyncio.gather(*held)
            with pytest.raises(StopAsyncIteration):
                await dependency.__anext__()

    assert run_coroutine(scene(), timeout=60) == "hashed"


def test_a_route_that_finds_nothing_to_hash_gives_its_turn_back_at_once(one_turn):
    async def request():
        dependency = H.take_for_request()
        await dependency.__anext__()
        taken = one_turn.try_take()
        H.let_go()
        free = one_turn.try_take()
        one_turn.give_back(free)
        with pytest.raises(StopAsyncIteration):
            await dependency.__anext__()
        return taken, free

    assert run_coroutine(request()) == (None, 0)
    assert one_turn.try_take() == 0
    one_turn.give_back(0)
    H.let_go()                                     # with no turn held: nothing to do


# ---- the shipped setup on a small server ---------------------------------------------------------------------------

def _bytes(size: str) -> int:
    size = size.partition(":-")[2].rstrip("}") or size          # the figure where .env has no line for it
    return int(size[:-1]) * {"k": 1024, "m": MiB, "g": 1024 * MiB}[size[-1].lower()]


@pytest.mark.parametrize("compose,service", [("docker-compose.secure.yml", "vault"),
                                             ("docker-compose.secure.yml", "vault-api"),
                                             ("docker-compose.yml", "vault-api")])
def test_a_512_mib_server_with_the_shipped_setup_counts_what_was_free_not_its_512(tmp_path, compose, service):
    """The shipped setup gives the web server's container a 4 GiB limit, above a 512 MiB server's memory, where the
    database, the cache and the system run too: it counts what was free as it started and what it used then. Laid
    out as such a server could be at the vault's start (230 MiB free, the vault using 110 MiB), one hash at once,
    not the two that 512 MiB would give. The line of a server the system ended says both figures."""
    import yaml
    limit = _bytes(yaml.safe_load((ROOT / "deploy" / compose).read_text(encoding="utf-8"))["services"][service]
                   ["mem_limit"])
    assert limit == 4096 * MiB
    root = _system(tmp_path, max=f"{limit}\n", meminfo=_meminfo(512, 230), current=f"{110 * MiB}\n", stat="file 0\n")
    reading = M.for_the_vault(root)
    assert (reading.limit, reading.own) == (340 * MiB, False)
    assert H.turns_for(reading.limit, H.at_rest({})) == 1 and H.turns_for(512 * MiB, H.at_rest({})) == 2
    assert M.as_said(root) == "this container may use 4096 MiB; the host has 512 MiB"


def test_a_limit_within_the_hosts_memory_is_said_alone(tmp_path):
    root = _system(tmp_path, max=f"{336 * MiB}\n", meminfo=_meminfo(1024, 900))
    assert M.as_said(root) == "this container may use 336 MiB"


def test_beside_the_web_server_sftp_takes_one_turn_unless_its_own_limit_counts_more(monkeypatch, capsys):
    """In the split layout the web and SFTP containers each count what the host had free: their turns would add up
    on one host. The SFTP server takes one, unless its container's own limit counted them."""
    monkeypatch.setattr(M, "for_the_vault", lambda: M.Reading(1024 * MiB, "what the host had free", False))
    monkeypatch.setattr(H, "_turns", None)
    assert H.turns().count == 8 and not H.turns().own
    H.at_most_one_unless_its_own_limit()
    assert H.turns().count == 1
    assert "Password hashes of this server: 1 at once" in capsys.readouterr().out
    monkeypatch.setattr(H, "_turns", H._Turns(4, None, 512 * MiB, own=True))
    H.at_most_one_unless_its_own_limit()
    assert H.turns().count == 4


def test_the_sftp_server_counts_so_before_it_serves():
    source = (ROOT / "app" / "sftp" / "sftp_server.py").read_text(encoding="utf-8")
    main = source[source.rindex("if __name__ == '__main__':"):]
    assert main.index("hash_slots.at_most_one_unless_its_own_limit()") < main.index("start_sftp_server()")


def test_an_account_deleted_while_its_request_waited_for_a_place_is_told_so_and_not_a_server_error():
    """A row deleted under the request, read again after the wait. A vault deleted so is not a person signed out.
    Mutations: the error let through; every row taken for the account: caught."""
    from fastapi import HTTPException
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import StaticPool
    from app.api import api_server
    from app.core import models as m
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    for kind, table, status, said in ((m.User, "users", 401, "User not found"),
                                      (m.Vault, "vaults", 404, "Vault not found")):
        kind.__table__.create(engine)
        with Session(engine) as db:
            row = kind(id=uuid.uuid4(), **({"username": "ada", "email": "ada@example.com", "password_hash": "x"}
                                           if kind is m.User else {"name": "files", "owner_id": uuid.uuid4()}))
            db.add(row)
            db.commit()
            row.id
            db.execute(text(f"DELETE FROM {table}"))
            db.commit()
            with pytest.raises(HTTPException) as answer:
                run_coroutine(api_server._admitted_off_the_loop(db, lambda: row.is_active))
        assert (answer.value.status_code, answer.value.detail) == (status, said)
