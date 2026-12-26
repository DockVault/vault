"""A piece of an upload, a cancel and the clean-up beside each other, on a real PostgreSQL in a throwaway container
(docker; PUT /vaults/{vault_id}/uploads/{session_id}/chunks/{chunk_index}, upload_chunk in app/api/api_server.py).

The pieces stored are counted in a thread before the upload's row is locked (app/core/upload_pieces.py), so whoever
ends the upload meanwhile does not wait for the count, and the piece is refused after it. What is not the subject is
stood in for: the second look at who sends (_reauthorize_after_body), the same-name lock (Redis), the live events.

And a client that leaves while its upload is finished, from the page, on an upload link and from a terminal: the file
that is stored has its record, its owner is told and its name is free. The pieces are removed after all that, and no
answer waits for it.
"""
import asyncio
import errno
import inspect
import threading
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from _async_run import run_coroutine
from _pieces_removed import to_the_end
from test_chunked_finish_cancelled_pg import (  # noqa: F401
    REQUEST, _finish, _finishing, _open, _state, pg_url, signed_in, world)
import test_upload_link_finish_pg as links
from test_upload_link_finish_pg import _session, _staging

from app.api import api_server as api
from app.core import models as m
from app.services import vault_service as vs

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture
def upload(signed_in, monkeypatch):  # noqa: F811
    """An upload of 3,000 bytes in three pieces, the first of 1,000 stored."""
    async def let_in(*a, **k):
        return None
    monkeypatch.setattr(api, "_reauthorize_after_body", let_in)
    w = signed_in
    w.sid = _open(w, 1000)
    with w.engine.begin() as c:
        c.execute(text("UPDATE chunked_upload_sessions SET total_size = 3000, total_chunks = 3 WHERE id = :i"),
                  {"i": w.sid})
    return w


async def _send(w, index, data):
    async def body():
        yield data
    db = _session(w)
    try:
        return await inspect.unwrap(api.upload_chunk)(
            w.vault, w.sid, index, SimpleNamespace(headers={"authorization": "Bearer t"}, stream=body),
            current_user=db.get(m.User, w.owner), db=db, x_vault_password=None,
            x_vault_receipt=None)
    finally:
        db.close()


def _entered(w):
    with w.engine.connect() as c:
        return tuple(c.execute(text("SELECT chunks_received, bytes_received FROM chunked_upload_sessions WHERE id = :i"),
                               {"i": w.sid}).one())


def _stored(w):
    folder = _staging(w, w.sid)
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else None


def test_pieces_side_by_side_are_each_entered_and_the_file_is_whole(upload):
    async def both():
        return await asyncio.gather(_send(upload, 1, b"b" * 1000), _send(upload, 2, b"c" * 1000))
    said = run_coroutine(both())
    assert sorted(one["received"] for one in said) == [2, 3] and _entered(upload) == (3, 3000)
    assert _finish(upload, upload.sid)["size"] == 3000 and _stored(upload) is None


def test_two_pieces_at_the_edge_of_the_size_and_one_is_taken(upload):
    async def both():
        return await asyncio.gather(_send(upload, 1, b"b" * 1500), _send(upload, 2, b"c" * 1500),
                                    return_exceptions=True)
    said = run_coroutine(both())
    assert [one.status_code for one in said if isinstance(one, Exception)] == [413], said
    assert _entered(upload) == (2, 2500)


def test_a_piece_that_replaces_one_is_entered_once(upload):
    assert run_coroutine(_send(upload, 0, b"a" * 1400))["bytes_received"] == 1400
    assert _entered(upload) == (1, 1400)


def test_a_server_that_starts_again_counts_what_is_on_the_disk(upload, monkeypatch):
    """It was ended after a piece was stored and before the row counted it. Mutation: the row believed at once."""
    run_coroutine(_send(upload, 1, b"b" * 900))
    with upload.engine.begin() as c:
        c.execute(text("UPDATE chunked_upload_sessions SET chunks_received = 1, bytes_received = 1000 WHERE id = :i"),
                  {"i": upload.sid})
    monkeypatch.setattr(api.upload_pieces, "readings", api.upload_pieces.Readings())
    assert run_coroutine(_send(upload, 2, b"c" * 900))["bytes_received"] == 2800
    assert run_coroutine(_send(upload, 1, b"d" * 1000))["bytes_received"] == 2900 and _entered(upload) == (3, 2900)


@pytest.mark.parametrize("way", ["signed in", "a link"])
def test_an_upload_ended_since_it_was_read_takes_no_piece(upload, monkeypatch, way):
    """The row was read in this transaction before it is locked: the lock reads it again. Mutation: without
    populate_existing the row is as it was read, still active: caught."""
    w, sid = upload, upload.sid
    if way == "a link":
        link = links._link(w)
        w.vault, sid = link.vault, links._open(w, link, 1000)

    def ended(db):
        assert db.get(m.ChunkedUploadSession, sid).status == "active"
        with w.engine.begin() as c:
            c.execute(text("UPDATE chunked_upload_sessions SET status = 'cancelled' WHERE id = :i"), {"i": sid})
    before = sorted(p.name for p in _staging(w, sid).iterdir())
    if way == "a link":
        resolve, times = api._receiver_resolve_session, []

        def resolved(db, *args):
            found = resolve(db, *args)
            times.append(1)
            if len(times) == 2:                 # after the body
                ended(db)
            return found
        monkeypatch.setattr(api, "_receiver_resolve_session", resolved)
        piece = _send_on_a_link(w, link, sid)
    else:
        async def let_in(db, *args):
            ended(db)
        monkeypatch.setattr(api, "_reauthorize_after_body", let_in)
        piece = _send(w, 0, b"b" * 900)
    with pytest.raises(api.HTTPException) as refused:
        run_coroutine(piece)
    assert refused.value.status_code == (404 if way == "a link" else 409)
    assert sorted(p.name for p in _staging(w, sid).iterdir()) == before


async def _send_on_a_link(w, link, sid):
    async def body():
        yield b"b" * 900
    db = _session(w)
    try:
        return await api.receiver_upload_chunk(link.token, sid, 0, SimpleNamespace(headers={}, stream=body), db=db)
    finally:
        db.close()


@pytest.mark.parametrize("way", ["signed in", "a link"])
def test_nobody_waits_for_the_row_while_a_row_that_says_too_much_is_checked(upload, monkeypatch, way):
    """Mutation: the row not let go before the pieces are gone through: caught."""
    w, sid, real, free = upload, upload.sid, api._stored_beside, []
    link = links._link(w) if way == "a link" else None
    if link:
        w.vault, sid = link.vault, links._open(w, link, 1000)
    with w.engine.begin() as c:
        c.execute(text("UPDATE chunked_upload_sessions SET total_size = 1000, bytes_received = 5000 WHERE id = :i"),
                  {"i": sid})
    api.upload_pieces.readings.agreed(sid)

    def looked(*args):
        with w.engine.begin() as c:
            free.append(c.execute(text("SELECT 1 FROM chunked_upload_sessions WHERE id = :i FOR UPDATE SKIP LOCKED"),
                                  {"i": sid}).all())
        return real(*args)
    monkeypatch.setattr(api, "_stored_beside", looked)
    said = run_coroutine(_send_on_a_link(w, link, sid) if link else _send(w, 0, b"b" * 900))
    assert (said["received"], said["bytes_received"]) == (1, 900) and free == [[(1,)]]


@pytest.mark.parametrize("step", ["seal_stream_to_file", "sync_directory"])
@pytest.mark.parametrize("way", ["signed in", "a link"])
def test_a_piece_that_meets_a_full_disk_is_said_as_that(upload, monkeypatch, way, step):
    """It was an error of the vault's own (500). The upload stays, and the same piece is taken once there is room."""
    w, sid = upload, upload.sid
    link = links._link(w) if way == "a link" else None
    if link:
        w.vault, sid = link.vault, links._open(w, link, 1000)

    async def send():
        if link:
            return await _send_on_a_link(w, link, sid)
        monkeypatch.setattr(inspect, "unwrap", lambda route: just_ours)
        return await _send(w, 0, b"b" * 900)
    raw = inspect.unwrap(api.upload_chunk)
    just_ours = inspect.unwrap(api.upload_chunk, stop=lambda route: route.__wrapped__ is raw)

    def full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")

    async def full_too(*args, **kwargs):
        full()
    with monkeypatch.context() as disk:
        if step == "sync_directory":
            disk.setattr(api.durable_write, step, full)
        else:
            disk.setattr(api, step, full_too)
        with pytest.raises(api.HTTPException) as refused:
            run_coroutine(send())
    assert (refused.value.status_code, refused.value.detail) == (
        507, api._LINK_HAS_NO_ROOM if link else api.free_space.FULL_TEXT)
    assert not list(_staging(w, sid).glob(".chunk_*"))
    said = run_coroutine(send())
    assert (said["received"], said["bytes_received"]) == (1, 900)


async def _ended_by_a_cancel(w, db):
    route = inspect.unwrap(api.cancel_chunked_upload)
    said = await route(w.vault, w.sid, REQUEST, current_user=db.get(m.User, w.owner), db=db, x_vault_password=None,
            x_vault_receipt=None)
    assert said["message"] == "Upload cancelled"


async def _ended_by_the_clean_up(w, db):
    said = await api._sweep_orphaned_upload_chunks(db, idle_minutes=0, vault_id=w.vault)
    assert (said["rows_pruned"], said["dirs_removed"]) == (1, 1), said


@pytest.mark.parametrize("module, step", [(api, "_stored_beside"), (api.durable_write, "sync_directory")],
                         ids=["counted", "put on the disk"])
@pytest.mark.parametrize("end, answer, sessions", [(_ended_by_a_cancel, 409, ["cancelled"]),
                                                   (_ended_by_the_clean_up, 404, [])], ids=["a cancel", "the clean-up"])
def test_an_upload_ended_while_a_piece_is_at_work(upload, monkeypatch, end, answer, sessions, module, step):
    """While the others are counted, and while its name is put on the disk: whoever ends the upload does not wait for
    that, the piece is refused, and nothing is written after it. Mutations: the row locked before the count, or kept
    while the disk is at work: caught."""
    w, counting, go, real = upload, threading.Event(), threading.Event(), getattr(module, step)

    def held(*args):
        if step == "_stored_beside" or (_staging(w, w.sid) / "chunk_000001").exists():     # not as the folder is made
            counting.set()
            assert go.wait(30), "never let go"
        return real(*args)
    monkeypatch.setattr(module, step, held)

    def ended():
        return list(_state(w).sessions.values()) == sessions

    def nobody_has_the_row():
        with w.engine.begin() as c:
            c.execute(text("SET LOCAL lock_timeout = '1s'"))
            c.execute(text("SELECT 1 FROM chunked_upload_sessions WHERE id = :i FOR UPDATE"), {"i": w.sid})

    async def scene():
        db = _session(w)
        try:
            piece = asyncio.create_task(_send(w, 1, b"b" * 1000))
            assert await asyncio.to_thread(counting.wait, 30)
            await asyncio.to_thread(nobody_has_the_row)
            ending = asyncio.create_task(end(w, db))
            for _ in range(500):
                if await asyncio.to_thread(ended):
                    break
                await asyncio.sleep(0.02)
            else:
                raise AssertionError("the end waits for the count")
            go.set()
            (said,) = await asyncio.gather(piece, return_exceptions=True)
            await ending
            return said
        finally:
            go.set()
            db.close()
    said = run_coroutine(to_the_end(scene()))
    assert getattr(said, "status_code", said) == answer, said
    assert _stored(w) is None and ended()


# --------------------------------------------------------------- the record comes before the clearing up

class _Form:
    """The file of a form as a terminal sends it, taken in already (app/core/link_terminal.py, FormFile)."""
    name, size = "report.pdf", 1000

    async def piece(self, length):
        yield b"a" * length

    async def end(self):
        pass


def _from_the_page(w, db):
    return _finishing(w, _open(w, 1000), db)


def _on_a_link(w, db):
    w.link = links._link(w)
    w.vault, sid = w.link.vault, links._open(w, w.link, 1000)
    return api.receiver_complete_upload(w.link.token, sid, REQUEST, db=db)


def _from_a_terminal(w, db):
    w.link = links._link(w)
    w.vault, link = w.link.vault, db.get(m.Receiver, w.link.id)
    admitted = api._AdmittedReceiver(link, db.get(m.Vault, w.vault), db.get(m.User, w.link.owner), None, "192.0.2.9",
                                     lambda *a, **k: None)
    return api._receiver_take_the_form(w.link.token, _Form(), admitted, link.id, REQUEST, db)


@pytest.fixture
def told(signed_in, monkeypatch):  # noqa: F811
    """What was done about the stored file, in its order, but for the record, which is in the database."""
    told = []
    monkeypatch.setattr(api, "_release_web_upload_name", lambda *a: told.append("the name given back"))
    monkeypatch.setattr(api, "_tell_receiver_owner", lambda *a: told.append("the owner told"))
    monkeypatch.setattr(api, "_count_replaced", lambda *a: told.append("the replaced counted"))
    return told


WAYS = {"the page": (_from_the_page, "file_upload", ["the name given back", "the replaced counted"]),
        "a link": (_on_a_link, "receiver_upload_complete", ["the owner told"]),
        "a terminal": (_from_a_terminal, "receiver_upload_complete", ["the owner told"])}


def _all_done(w, action):
    """The file is there, once, with its record, and nothing of its upload holds anything."""
    after = _state(w)
    assert (after.sizes, after.blobs == after.paths) == ([1000], True), after
    assert set(after.sessions.values()) <= {"completed"}, after
    with w.engine.connect() as c:
        recorded = c.execute(text("SELECT count(*) FROM audit_logs WHERE action = :a AND resource_id = :i"),
                             {"a": action, "i": str(_file(c, w))}).scalar_one()
        reserved = c.execute(text("SELECT coalesce(sum(reserved_bytes), 0) FROM receivers WHERE vault_id = :v"),
                             {"v": w.vault}).scalar_one()
    assert (recorded, reserved) == (1, 0)


def _file(c, w):
    return c.execute(text("SELECT id FROM files WHERE vault_id = :v"), {"v": w.vault}).scalar_one()


@pytest.mark.parametrize("way", sorted(WAYS))
@pytest.mark.parametrize("step", ["_seal_file_checksum", "log_action"])
def test_a_client_that_leaves_as_its_file_is_stored_leaves_nothing_undone(
        signed_in, told, monkeypatch, way, step):  # noqa: F811
    """As the row is written, and as the record is: the work goes on to its end without the client. Mutations: the
    record, or the notice, in a step after the row's: caught."""
    begin, action, all_told = WAYS[way]
    w, reached, go = signed_in, threading.Event(), threading.Event()
    owner = vs if step == "_seal_file_checksum" else api.AuditLogger
    original = getattr(owner, step)

    def held(*args, **kwargs):
        if step == "_seal_file_checksum" or kwargs.get("action") == action:
            reached.set()
            assert go.wait(30), "never let go"
        return original(*args, **kwargs)
    monkeypatch.setattr(owner, step, held)

    async def scene():
        db = _session(w)
        try:
            request = asyncio.create_task(begin(w, db))
            assert await asyncio.to_thread(reached.wait, 30), request
            request.cancel()
            go.set()
            with pytest.raises(asyncio.CancelledError):
                await request
        finally:
            go.set()
            db.close()
    run_coroutine(to_the_end(scene()))
    assert told == all_told
    _all_done(w, action)
    assert not list((w.storage / "_uploads").iterdir())


@pytest.mark.parametrize("way", sorted(WAYS))
@pytest.mark.parametrize("held", ["while they are removed", "while that waits for a place"])
def test_no_answer_waits_for_the_removal_of_the_pieces(signed_in, told, monkeypatch, way, held):  # noqa: F811
    """Everything about the file is done, and the client answered, while its pieces are still there. Mutation: the
    removal waited for, before the record or after it: caught."""
    begin, action, all_told = WAYS[way]
    w, go, real = signed_in, threading.Event(), api.upload_pieces.remove_now

    async def scene():
        db, places = _session(w), api.upload_pieces.readings._short
        try:
            if held == "while they are removed":
                monkeypatch.setattr(api.upload_pieces, "remove_now", lambda folder: go.wait(30) and real(folder))
            else:
                seal = vs._seal_file_checksum           # from the file's row on: a terminal's pieces need places

                def then_none_is_free(*args, **kwargs):
                    places._free = 0
                    return seal(*args, **kwargs)
                monkeypatch.setattr(vs, "_seal_file_checksum", then_none_is_free)
            async with asyncio.timeout(10):
                said = await begin(w, db)
            there = len(list((w.storage / "_uploads").iterdir()))
            if held != "while they are removed":
                places._free = api.upload_pieces.SHORT_PLACES
                async with places.one("somebody else"):
                    pass                                # a place given back: the next in the line has it
            return said, there
        finally:
            places._free = api.upload_pieces.SHORT_PLACES
            go.set()
            db.close()
    said, there = run_coroutine(to_the_end(scene()))
    assert said and there == 1 and told == all_told
    _all_done(w, action)
    assert not list((w.storage / "_uploads").iterdir())
