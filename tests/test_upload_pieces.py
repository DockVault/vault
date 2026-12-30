"""The pieces of an unfinished upload are read and removed off the event loop (app/core/upload_pieces.py), offline.

Whatever goes through all of them runs in a thread, one reading at a time for an upload and few together, before a
connection or the row's lock is taken. No test here measures a time: they look at
which thread opened the files, how many were open to it, and who has a place. The chunk routes run through the stand-in
session of tests/test_upload_stream_holds_no_connection.py; tests/test_upload_pieces_pg.py has the same on PostgreSQL.
"""
import ast
import asyncio
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from _own_names import own_names
from test_upload_stream_holds_no_connection import (_auth_world, _Pool, _raw, _receiver_world, _Request,
                                                    _StandInSession)

from app.api import api_server as S
from app.core import upload_chunk_crypto, upload_pieces
from app.core.hash_slots import Busy

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parent.parent


# ---- places and turns ------------------------------------------------------------------------------------------

def _held(name, running, go, **how):
    """What runs under a place: says that it runs, and waits to be let go."""
    def work():
        running.append(name)
        assert go.wait(30), "never let go"
        return name
    return work


async def _until(true):
    for _ in range(3000):
        if true():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("never came")


def test_nobody_has_two_places_and_large_uploads_leave_the_others_theirs():
    """One person with many large uploads, and all links together, have one of the places of the large ones each;
    whoever sends an ordinary file never waits behind them."""
    async def scene():
        readings, running, go = upload_pieces.Readings(), [], threading.Event()
        large = upload_pieces.SHORT_PIECES + 1

        def ask(whose, pieces, **how):
            return asyncio.create_task(readings.run(whose, pieces, _held((whose, pieces), running, go), **how))
        tasks = [ask("link 1", large, link=True), ask("link 2", large, link=True), ask("ada", large),
                 ask("ada", large + 1), ask("ben", large)]
        await _until(lambda: len(running) == 2)
        tasks += [ask("ada", 5), ask("ada", 6), ask("cy", 5), ask("link 1", 5, link=True)]
        await _until(lambda: len(running) == 5)
        await asyncio.sleep(0.05)
        first = set(running)
        go.set()
        await asyncio.gather(*tasks)
        return first, running[5:], readings
    first, later, readings = run_coroutine(scene())
    large = upload_pieces.SHORT_PIECES + 1
    assert first == {("ada", large), ("link 1", large), ("ada", 5), ("cy", 5), ("link 1", 5)}
    assert set(later) == {("ada", large + 1), ("link 2", large), ("ben", large), ("ada", 6)}
    for places, all_of_them in ((readings._short, upload_pieces.SHORT_PLACES),
                                (readings._long, upload_pieces.LONG_PLACES)):
        assert (places._free, places._have, places._line) == (all_of_them, set(), [])


def test_who_waits_too_long_is_told_busy_and_one_that_left_keeps_no_place(monkeypatch):
    async def scene():
        readings, running, go = upload_pieces.Readings(), [], threading.Event()
        first = asyncio.create_task(readings.run("ada", 1, _held("first", running, go)))
        await _until(lambda: running)
        gone = asyncio.create_task(readings.run("ada", 1, _held("gone", running, go)))
        await asyncio.sleep(0.01)
        gone.cancel()
        with pytest.raises(asyncio.CancelledError):
            await gone
        monkeypatch.setattr(upload_pieces, "WAIT_SECONDS", 0.05)
        with pytest.raises(Busy) as busy:
            await readings.run("ada", 1, _held("late", running, go))
        assert busy.value.status_code == 503 and busy.value.headers["Retry-After"]
        async with readings.turn("upload"):
            with pytest.raises(Busy):
                async with readings.turn("upload"):
                    pass
            async with readings.turn("another upload"):
                pass
        assert not readings._uploads
        # Cancelled while its work runs: the place comes back once the work has ended, not before.
        first.cancel()
        await asyncio.sleep(0.05)
        assert not first.done() and readings._short._have == {"ada"}
        go.set()
        with pytest.raises(asyncio.CancelledError):
            await first
        assert readings._short._free == upload_pieces.SHORT_PLACES
        return running
    assert run_coroutine(scene()) == ["first"]


def test_a_removal_without_a_place_leaves_the_folder_to_the_clean_up(tmp_path, monkeypatch):
    monkeypatch.setattr(upload_pieces, "WAIT_SECONDS", 0.05)
    (tmp_path / "up").mkdir()

    async def scene():
        readings, running, go = upload_pieces.Readings(), [], threading.Event()
        first = asyncio.create_task(readings.run("ada", 1, _held("first", running, go)))
        await _until(lambda: running)
        await readings.remove("ada", 1, tmp_path / "up")
        left = (tmp_path / "up").exists()
        go.set()
        await first
        await readings.remove("ada", 1, tmp_path / "up")
        return left
    assert run_coroutine(scene()) and not (tmp_path / "up").exists()


def test_a_removal_left_to_run_goes_on_without_whoever_asked(tmp_path):
    (tmp_path / "up").mkdir()

    async def scene():
        readings = upload_pieces.Readings()

        async def request():
            readings.leave("ada", 1, tmp_path / "up")
            await asyncio.sleep(30)
        asked = asyncio.create_task(request())
        await asyncio.sleep(0)
        assert readings._left
        asked.cancel()
        await _until(lambda: not (tmp_path / "up").exists() and not readings._left)
    run_coroutine(scene())


def test_a_folder_is_removed_whole_and_a_link_is_not_followed(tmp_path):
    folder, beside = tmp_path / "up", tmp_path / "kept"
    for one in (folder / "deeper", beside):
        one.mkdir(parents=True)
        (one / "chunk_000000").write_bytes(b"x")
    for i in range(50):
        (folder / f"chunk_{i:06d}").write_bytes(b"x")
    try:
        (folder / "a link").symlink_to(beside, target_is_directory=True)
        (tmp_path / "whole").symlink_to(beside, target_is_directory=True)
    except OSError:
        pytest.skip("no links here")
    upload_pieces.remove_now(folder)
    upload_pieces.remove_now(tmp_path / "whole")
    upload_pieces.remove_now(tmp_path / "never there")
    assert not folder.exists() and (beside / "chunk_000000").exists()


def test_a_thread_that_goes_through_much_rests(monkeypatch):
    rests = []
    own_names(monkeypatch, upload_pieces, "time", sleep=rests.append)
    monkeypatch.setattr(upload_pieces, "WORK_SECONDS", 0.0)
    assert list(upload_pieces.unhurried(range(7))) == list(range(7)) and len(rests) == 7


# ---- what reads the pieces, and where --------------------------------------------------------------------------

READERS = {"_stored_beside", "_stored_and_hashes", "_received_chunk_indices", "_chunk_hashes", "_dir_size_bytes",
           "_size_and_remove", "upload_pieces.remove_now", "remove_now", "shutil.rmtree", "fail_chunk_session"}


def test_no_route_goes_through_the_pieces_on_the_event_loop():
    """In every async function of the server: each of these is handed on, never called where the loop runs."""
    found = []

    def visit(node, name):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.Lambda)):
                continue
            if isinstance(child, ast.Call) and ast.unparse(child.func) in READERS:
                found.append((name, ast.unparse(child.func)))
            visit(child, name)
    tree = ast.parse((ROOT / "app/api/api_server.py").read_text(encoding="utf-8"))
    routes = [node for node in ast.walk(tree) if isinstance(node, ast.AsyncFunctionDef)]
    for node in routes:
        visit(node, node.name)
    assert len(routes) > 200 and found == []


async def _as_it_came(stream, dest_path, limit, session_id, chunk_index):
    body = b"".join([piece async for piece in stream])
    Path(dest_path).write_bytes(body)
    return len(body), "digest"


def _body(data):
    async def gen():
        yield data
    return gen()


@pytest.fixture(params=["signed in", "upload link"])
def sending(request, monkeypatch, tmp_path):
    """Sends a piece as either route takes it, each on a session of its own: 64 bytes were declared."""
    pool = _Pool()
    if request.param == "upload link":
        db, sid, _ = _receiver_world(monkeypatch, tmp_path, pool)
    else:
        db, sid, vid, user, _ = _auth_world(monkeypatch, tmp_path, pool)
        ada = SimpleNamespace(id=user.id)

        class Vaults:
            """Each request asks on its own session."""
            def __init__(self, own, _permissions):
                self._db = own

            def get_vault(self, *a, **k):
                self._db.query(S.Vault).first()
        monkeypatch.setattr(S, "VaultService", Vaults)
    monkeypatch.setattr(upload_pieces, "readings", upload_pieces.Readings())
    monkeypatch.setattr(S, "seal_stream_to_file", _as_it_came)
    monkeypatch.setattr(S, "sealed_plaintext_size", upload_chunk_crypto.sealed_plaintext_size)

    latest = {}

    def rows(model, session):
        """The upload's row keeps what a piece entered."""
        row = db.provider(model, session)
        if model is S.ChunkedUploadSession:
            fields = object.__getattribute__(row, "_fields")
            fields.update({name: latest["row"][name] for name in ("chunks_received", "bytes_received") if latest})
            latest["row"] = fields
        return row

    async def send(index, data):
        own = _StandInSession(pool, rows)
        body = _Request(_body(data), headers={"authorization": "Bearer t"})
        if request.param == "upload link":
            return await S.receiver_upload_chunk("tok", sid, index, body, db=own)
        return await _raw(S.upload_chunk)(vid, sid, index, body, current_user=ada, db=own, x_vault_password=None)
    return SimpleNamespace(send=send, pool=pool, folder=tmp_path / "sess")


def test_a_piece_counts_the_others_off_the_loop_without_a_connection(sending, monkeypatch):
    """Every other piece opened once, in a thread of its own kind; the new one not at all."""
    sending.folder.mkdir()
    for i in range(1, 3):
        (sending.folder / f"chunk_{i:06d}").write_bytes(b"x" * 10)
    opened, connections = [], []

    def size(path):
        opened.append((path.name, threading.current_thread().name.startswith("upload-pieces")))
        connections.append(sending.pool.checked_out)
        return upload_chunk_crypto.sealed_plaintext_size(path)
    monkeypatch.setattr(S, "sealed_plaintext_size", size)
    said = run_coroutine(sending.send(0, b"y" * 28))
    assert (said["received"], said["bytes_received"], said["complete"]) == (3, 48, True)
    assert sorted(opened) == [("chunk_000001", True), ("chunk_000002", True)]
    assert connections == [0, 0], "a connection was held while the others were counted"


def test_two_pieces_at_the_same_moment_never_pass_on_one_count(sending, monkeypatch):
    """Room for one of them: both have arrived before either is counted. Mutation: the turn, or the sum looked at
    after it: both are taken."""
    sending.folder.mkdir()
    (sending.folder / "chunk_000000").write_bytes(b"x" * 30)
    arrived = []

    async def together(stream, dest_path, *rest):
        done = await _as_it_came(stream, dest_path, *rest)
        arrived.append(1)
        await _until(lambda: len(arrived) == 2)
        return done
    monkeypatch.setattr(S, "seal_stream_to_file", together)
    count = upload_pieces.readings.run

    async def counted(*args, **how):            # and what follows the count takes its time
        said = await count(*args, **how)
        await asyncio.sleep(0.1)
        return said
    monkeypatch.setattr(upload_pieces.readings, "run", counted)

    async def both():
        return await asyncio.gather(sending.send(1, b"a" * 20), sending.send(2, b"b" * 20), return_exceptions=True)
    said = run_coroutine(both())
    refused = [one for one in said if isinstance(one, Exception)]
    assert [one.status_code for one in refused] == [413], said
    assert [one["bytes_received"] for one in said if isinstance(one, dict)] == [50]
    assert sum(p.stat().st_size for p in sending.folder.glob("chunk_*")) == 50
    assert not list(sending.folder.glob(".chunk_*")), "the refused piece was left on the disk"


@pytest.fixture
def gone_through(monkeypatch):
    """How many times all the pieces of an upload were gone through."""
    times, real = [], S._stored_beside
    monkeypatch.setattr(S, "_stored_beside", lambda *args: times.append(1) or real(*args))
    return times


def test_a_piece_sent_again_is_counted_once(sending, gone_through):
    """Mutation: the piece it replaces is not taken off the row's count, or not its bytes: caught."""
    assert run_coroutine(sending.send(0, b"a" * 30))["bytes_received"] == 30
    said = run_coroutine(sending.send(0, b"b" * 48))
    assert (said["received"], said["bytes_received"], len(gone_through)) == (1, 48, 1)
    assert (sending.folder / "chunk_000000").read_bytes() == b"b" * 48


def test_the_pieces_are_gone_through_once_and_not_for_every_piece(sending, gone_through):
    """However many there are, one that arrives costs what the first one did. Mutation: the upload never counts as
    counted: caught."""
    said = [run_coroutine(sending.send(i, b"a" * 20)) for i in range(3)]
    assert [(one["received"], one["bytes_received"], one["complete"]) for one in said] == [
        (1, 20, False), (2, 40, False), (3, 60, True)]
    assert len(gone_through) == 1


def test_the_size_that_was_declared_holds_by_the_rows_count_too(sending, gone_through):
    """64 bytes were declared. The one refused is not stored and not counted, and refused only once they were all gone
    through."""
    for i in range(2):
        run_coroutine(sending.send(i, b"a" * 30))
    with pytest.raises(S.HTTPException) as refused:
        run_coroutine(sending.send(2, b"b" * 5))
    assert refused.value.status_code == 413 and not (sending.folder / "chunk_000002").exists()
    said = run_coroutine(sending.send(2, b"b" * 4))
    assert (said["received"], said["bytes_received"], len(gone_through)) == (3, 64, 2)


def test_a_piece_stored_and_not_counted_is_counted_with_the_next(sending, gone_through, monkeypatch):
    """The disk fails between the two: the row is behind, so the next piece goes through them all, once. Mutation: the
    row still counts as right: caught."""
    real, broke = S.durable_write.sync_directory, []

    def breaks_once(folder):
        if (sending.folder / "chunk_000001").exists() and not broke:
            broke.append(1)
            raise OSError(5, "the disk did not answer")
        return real(folder)
    monkeypatch.setattr(S.durable_write, "sync_directory", breaks_once)
    run_coroutine(sending.send(0, b"a" * 20))
    with pytest.raises(OSError):
        run_coroutine(sending.send(1, b"b" * 20))
    said = run_coroutine(sending.send(2, b"c" * 20))
    assert (said["received"], said["bytes_received"], len(gone_through)) == (3, 60, 2)


def test_a_piece_that_cannot_be_read_as_it_is_replaced_has_them_all_gone_through(sending, gone_through, monkeypatch):
    """Too many open files, or a disk that does not answer once. It counted as no bytes, so the row stayed too high,
    and the last piece was refused until the server started again. Mutation: an error counts as 0 bytes: caught."""
    for i in range(2):
        run_coroutine(sending.send(i, b"a" * 20))
    real, broke = S.sealed_plaintext_size, []

    def fails_once(path):
        if path.name == "chunk_000001" and not broke:
            broke.append(1)
            raise OSError(24, "Too many open files")
        return real(path)
    monkeypatch.setattr(S, "sealed_plaintext_size", fails_once)
    said = run_coroutine(sending.send(1, b"b" * 20))
    assert (said["received"], said["bytes_received"], len(gone_through), broke) == (2, 40, 2, [1])
    assert run_coroutine(sending.send(2, b"c" * 24))["bytes_received"] == 64 and len(gone_through) == 2


def test_a_count_that_met_a_piece_it_could_not_read_is_not_kept(sending, gone_through, monkeypatch):
    """Mutation: the row counts as right after it: caught."""
    run_coroutine(sending.send(0, b"a" * 20))
    monkeypatch.setattr(upload_pieces, "readings", upload_pieces.Readings())
    real, broke = S.sealed_plaintext_size, []

    def fails_once(path):
        if not broke:
            broke.append(1)
            raise OSError(5, "the disk did not answer")
        return real(path)
    monkeypatch.setattr(S, "sealed_plaintext_size", fails_once)
    said = run_coroutine(sending.send(1, b"b" * 20))
    assert (said["received"], said["bytes_received"]) == (2, 20)
    said = run_coroutine(sending.send(2, b"c" * 20))
    assert (said["received"], said["bytes_received"], len(gone_through)) == (3, 60, 3)


def test_no_piece_is_refused_by_the_rows_count_alone(sending, gone_through):
    """A piece the row counts is gone from the disk: the row says too much. Mutation: refused by the row: caught."""
    for i in range(3):
        run_coroutine(sending.send(i, b"a" * 20))
    (sending.folder / "chunk_000001").unlink()
    said = run_coroutine(sending.send(1, b"b" * 24))
    assert (said["received"], said["bytes_received"], len(gone_through)) == (3, 64, 2)
    assert run_coroutine(sending.send(0, b"c" * 20))["bytes_received"] == 64 and len(gone_through) == 2


@pytest.mark.parametrize("length, most, coming", [("64", 64, 64), ("7", 64, 7), (None, 64, 64), ("x", 64, 64),
                                                  ("-5", 64, 0)])
def test_what_one_request_may_bring(length, most, coming):
    assert S._piece_bounds(64, length) == (most, coming)
    assert S._piece_bounds(10 ** 12, None) == (S._MAX_UPLOAD_CHUNK_BYTES,) * 2
    for total, more in ((64, "65"), (10 ** 12, str(S._MAX_UPLOAD_CHUNK_BYTES + 1))):
        with pytest.raises(S.HTTPException) as refused:
            S._piece_bounds(total, more)
        assert refused.value.status_code == 413


def test_what_is_remembered_of_uploads_does_not_grow_for_ever(monkeypatch):
    """The one not heard of for longest is forgotten, and would be counted once more."""
    monkeypatch.setattr(upload_pieces, "REMEMBERED", 2)
    readings = upload_pieces.Readings()
    for name in ("a", "b"):
        readings.agreed(name)
    readings.changing("a")
    readings.agreed("a")
    readings.agreed("c")
    assert [readings.counted(name) for name in "abc"] == [True, False, True]


def test_a_count_nobody_waits_for_leaves_nothing_behind(sending, monkeypatch):
    """The request ends in the middle of the count: no piece, no half of one, no turn and no place held."""
    counting, go, real = threading.Event(), threading.Event(), S._stored_beside

    def held(*args):
        counting.set()
        assert go.wait(30)
        return real(*args)
    monkeypatch.setattr(S, "_stored_beside", held)

    async def left():
        task = asyncio.create_task(sending.send(0, b"a" * 10))
        assert await asyncio.to_thread(counting.wait, 30)
        task.cancel()
        go.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    run_coroutine(left())
    readings = upload_pieces.readings
    assert not readings._uploads and not readings._short._have and not list(sending.folder.iterdir())
    assert sending.pool.checked_out == 0
