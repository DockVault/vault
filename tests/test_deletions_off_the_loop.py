"""Everyone is answered while a file or a folder is deleted.

A deleted file's bytes are overwritten before they are removed. That took ten seconds for a gigabyte, and ran on the web
server's event loop, which answers every request: with a folder of six gigabytes deleted, nobody was answered for 83
seconds. The rows are deleted there as before, a short transaction for each file; the bytes go in the lane for
overwriting, which has one thread, with no database connection held. Different deletions take turns there file by file,
and in the whole container one step of one file is overwritten at a time.
"""
import ast
import asyncio
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env
from _async_run import run_coroutine

set_bare_api_env()
import app.api.api_server as S  # noqa: E402  (after the settings it needs)
from app.core import hash_slots  # noqa: E402
from app.core.durable_write import WriteOut  # noqa: E402
from app.services import encrypted_file_storage  # noqa: E402

pytestmark = pytest.mark.unit

API = Path(S.__file__).parent


class _Session:
    def __init__(self, order):
        self.order = order

    def rollback(self):
        self.order.append("transaction ended")


def test_the_bytes_go_in_a_thread_one_after_another_and_the_loop_answers_meanwhile():
    order, answered = [], threading.Event()

    def remove(name):
        assert threading.current_thread().name.startswith("overwriting"), threading.current_thread().name
        order.append(f"{name} begun")
        assert answered.wait(20), "nobody was answered while the bytes were overwritten"
        order.append(f"{name} gone")

    def deletion():
        order.append("row 1")
        yield lambda: remove("1")
        order.append("row 2")
        yield lambda: remove("2")
        return "what the deletion returns"

    async def everyone():
        async def another_request():
            while not order or order[-1] != "1 begun":
                await asyncio.sleep(0.005)
            answered.set()
        said, _ = await asyncio.gather(S._deleted_off_the_loop(_Session(order), deletion()), another_request())
        return said

    assert run_coroutine(asyncio.wait_for(everyone(), 30)) == "what the deletion returns"
    assert order == ["row 1", "transaction ended", "1 begun", "1 gone", "row 2", "transaction ended", "2 begun",
                     "2 gone"]


def test_files_that_a_hold_keeps_let_the_others_in_between_too():
    """Nothing is removed for them, so nothing is waited for: a large folder's rows went in one go."""
    seen, at = [], [0]

    def deletion():
        for number in range(1, 51):
            at[0] = number
            yield None

    async def everyone():
        async def another_request():
            while at[0] < 50:
                seen.append(at[0])
                await asyncio.sleep(0)
        await asyncio.gather(S._deleted_off_the_loop(_Session([]), deletion()), another_request())

    run_coroutine(asyncio.wait_for(everyone(), 30))
    assert len(seen) > 40, seen


def test_a_deletions_note_does_not_wait_behind_the_overwriting():
    where = []
    note = S.removal_notes.Noting(lambda: where.append(threading.current_thread().name))
    run_coroutine(S._deleted_off_the_loop(_Session([]), iter([note])))
    assert where and not where[0].startswith("overwriting") and where[0] != threading.current_thread().name


def test_different_deletions_take_turns_file_by_file_one_at_a_time():
    """A small file never waits behind somebody else's whole folder, and two files are never overwritten at once."""
    gone, now, most, small_asked = [], [], [], threading.Event()

    def remove(name):
        now.append(name)
        most.append(len(now))
        if name == "folder 2":
            assert small_asked.wait(20)
        time.sleep(0.02)
        now.remove(name)
        gone.append(name)

    def folder():
        for number in range(1, 7):
            yield lambda: remove(f"folder {number}")

    async def everyone():
        async def small():
            while "folder 2" not in now:
                await asyncio.sleep(0.001)
            asked = asyncio.ensure_future(S._deleted_off_the_loop(_Session([]), iter([lambda: remove("small")])))
            await asyncio.sleep(0.02)
            small_asked.set()
            await asked
        await asyncio.gather(S._deleted_off_the_loop(_Session([]), folder()), small())

    run_coroutine(asyncio.wait_for(everyone(), 30))
    assert gone.index("small") == 2, gone
    assert max(most) == 1


def test_a_deletion_stopped_with_the_server_still_removes_its_file():
    """The row is gone by then. The request that is cancelled while its file waits for the thread is let go
    only once the bytes are gone. Mutation: a cancelled request's work dropped when no thread has taken it yet."""
    hold, removed = threading.Event(), []

    async def everyone():
        busy = asyncio.ensure_future(S._deleted_off_the_loop(_Session([]), iter([lambda: hold.wait(20)])))
        await asyncio.sleep(0.05)
        waiting = asyncio.ensure_future(S._deleted_off_the_loop(_Session([]), iter([lambda: removed.append("it")])))
        await asyncio.sleep(0.05)
        waiting.cancel()
        await asyncio.sleep(0.05)
        assert not waiting.done() and not removed
        hold.set()
        with pytest.raises(asyncio.CancelledError):
            await waiting
        await busy

    run_coroutine(asyncio.wait_for(everyone(), 30))
    assert removed == ["it"]


@pytest.fixture
def step(monkeypatch):
    """A step of 1 MiB."""
    monkeypatch.setattr(WriteOut, "_most", 2 * 1024 * 1024)
    return 1024 * 1024


@pytest.mark.skipif(os.name == "nt", reason="no file locks between processes here")
def test_another_process_of_the_container_overwrites_in_turn_too(tmp_path, step):
    """The SFTP server deletes in a process of its own, with the same memory and the same disk."""
    directory = hash_slots._shared_directory()
    other = subprocess.Popen([sys.executable, "-c", (
        "import fcntl, os, sys; f = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600); fcntl.flock(f, fcntl.LOCK_EX);"
        "print('has it', flush=True); sys.stdin.read()"), os.path.join(directory, "overwriting")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    blob = tmp_path / "blob"
    blob.write_bytes(b"x" * 100)
    mine = threading.Thread(target=encrypted_file_storage.overwrite, args=(blob,), daemon=True)
    try:
        assert other.stdout.readline().strip() == b"has it"
        mine.start()
        time.sleep(0.3)
        assert mine.is_alive() and blob.read_bytes() == b"x" * 100, "two overwrite at once"
    finally:
        other.communicate(timeout=20)       # it ends, and the system lets go of its lock
    mine.join(20)
    assert not mine.is_alive() and blob.read_bytes() != b"x" * 100


def test_a_small_file_goes_between_the_steps_of_a_large_one(tmp_path, step, monkeypatch):
    large, small = tmp_path / "large", tmp_path / "small"
    large.write_bytes(b"x" * step * 40)
    small.write_bytes(b"x" * 100)
    steps, real = [], encrypted_file_storage._a_step
    ends = {}

    def overwrite(name, path):
        encrypted_file_storage.overwrite(path)
        ends[name] = len(steps)

    def counted():
        steps.append(threading.current_thread().name)
        return real()

    monkeypatch.setattr(encrypted_file_storage, "_a_step", counted)
    first = threading.Thread(target=overwrite, args=("large", large))
    first.start()
    while len(steps) < 3:
        time.sleep(0.0005)
    overwrite("small", small)
    first.join(60)
    assert len(steps) == 41 and ends["small"] < ends["large"], ends


def test_without_a_place_for_the_locks_a_file_is_overwritten_all_the_same(tmp_path, step, monkeypatch):
    """Never only removed: what cannot be had is the turn between the processes."""
    blob = tmp_path / "blob"
    for directory in (None, str(tmp_path / "not there")):
        blob.write_bytes(b"x" * 100)
        monkeypatch.setattr(hash_slots, "_shared_directory", lambda: directory)
        if directory is None or os.name != "nt":
            encrypted_file_storage.overwrite(blob)
            assert blob.stat().st_size == 100 and blob.read_bytes() not in (b"x" * 100, bytes(100))


def test_what_a_deletion_refuses_reaches_its_route():
    def deletion():
        raise S.PermissionDeniedError("not yours")
        yield

    with pytest.raises(S.PermissionDeniedError):
        run_coroutine(S._deleted_off_the_loop(_Session([]), deletion()))


def _runs(function):
    """The calls ``function`` makes itself. What it only hands on (a lambda, a function given to a thread) is not one;
    a function of its own that it calls by name is."""
    own, calls, todo = {}, [], list(ast.iter_child_nodes(function))
    while todo:
        node = todo.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            own[node.name] = node
        elif not isinstance(node, (ast.Lambda, ast.ClassDef)):
            if isinstance(node, ast.Call):
                calls.append(node)
            todo.extend(ast.iter_child_nodes(node))
    for name in {call.func.id for call in calls if isinstance(call.func, ast.Name)} & set(own):
        if isinstance(own[name], ast.FunctionDef):
            calls.extend(_runs(own[name]))
    return calls


def _name(call):
    return getattr(call.func, "attr", None) or getattr(call.func, "id", None)


# Names that many things have: followed, they would lead from anywhere to anywhere.
COMMON = {"close", "run", "sweep", "rename", "finish", "main", "step", "submit", "write", "delete", "commit", "start",
          "_record", "_finalize"}


def _overwriting_on_the_loop(sources):
    """``(file, async function, what it calls)`` for each async function that comes, by names, to the overwriting of a
    stored file without leaving the event loop. ``still_to_remove`` given to a rename or a move says that nothing is
    removed there; and then the same function has to carry the removal out."""
    functions = [(name, node, _runs(node)) for name, source in sources for node in ast.walk(ast.parse(source))
                 if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    leads = {"overwrite", "secure_delete", "_destroy", "_destroy_blobs", "_remove_blobs"}
    while True:
        more = {node.name for _file, node, calls in functions
                if isinstance(node, ast.FunctionDef) and node.name not in COMMON | leads
                and any(_name(call) in leads for call in calls)}
        if not more:
            break
        leads |= more
    found = []
    for file, node, calls in functions:
        if isinstance(node, ast.AsyncFunctionDef):
            later = {id(call) for call in calls if "still_to_remove" in [word.arg for word in call.keywords]
                     or "still_to_remove" in [getattr(arg, "id", None) for arg in call.args]}
            found += [(file, node.name, _name(call)) for call in calls
                      if _name(call) in leads and id(call) not in later]
            if later and not {"_deleted_off_the_loop", "removal_of"} <= {_name(call) for call in calls}:
                found.append((file, node.name, "still_to_remove, and nobody removes it"))
    return found


def test_no_route_of_the_event_loop_overwrites_a_file_there():
    """Whichever way it comes to it: a deletion, a rename or a move onto the name of an expired file, or through a
    function in between. Only the start does, before it answers anybody. Mutations: a rename or a move that does not
    hand its list over; a list nobody carries out: caught."""
    app = API.parent
    found = _overwriting_on_the_loop((path.relative_to(app).as_posix(), path.read_text(encoding="utf-8"))
                                     for path in sorted(app.rglob("*.py")))
    assert found == [("api/api_server.py", "lifespan", "_add_name_uniqueness")]


def test_a_method_that_takes_the_list_removes_nothing_itself():
    """Each of its ways out: the rename of a sealed name has one of its own. Mutation: any of them removing: caught."""
    tree = ast.parse((API.parent / "services" / "vault_service.py").read_text(encoding="utf-8"))
    takes = {node.name: [_name(call) for call in _runs(node)] for node in ast.walk(tree)
             if isinstance(node, ast.FunctionDef)
             and "still_to_remove" in [arg.arg for arg in node.args.args + node.args.kwonlyargs]}
    assert {name: calls.count("_remove_now_or_later") for name, calls in takes.items()} == {
        "_remove_now_or_later": 0, "rename_file": 2, "move_file": 1}
    assert not [name for name, calls in takes.items() if "_remove_blobs" in calls and name != "_remove_now_or_later"]


@pytest.mark.parametrize("body", [
    "service.rename_file(1)", "helper()", "def own():\n        helper()\n    own()",
    "service.rename_file(1, still_to_remove=[])"])
def test_that_look_finds_each_way_to_it(body):
    source = ("class Service:\n    def rename_file(self, n):\n        self._remove_blobs([n])\n"
              "def helper():\n    service.rename_file(1)\n"
              f"async def route():\n    {body}\n")
    assert {name for _file, name, _call in _overwriting_on_the_loop([("x.py", source)])} == {"route"}


def test_that_look_lets_a_thread_do_it():
    source = ("def helper():\n    service._remove_blobs([1])\n"
              "async def route():\n    def own():\n        helper()\n    await run(own)\n    await run(helper)\n"
              "    await run(lambda: helper())\n")
    assert _overwriting_on_the_loop([("x.py", source)]) == []
