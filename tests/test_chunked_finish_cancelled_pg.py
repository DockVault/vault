"""A signed-in resumable upload's finish, cancelled, on a real PostgreSQL in a throwaway container (docker;
POST /vaults/{vault_id}/uploads/{session_id}/complete, _complete_chunked_upload in app/api/api_server.py).

When the server stops, it cancels the requests it is answering. The finish writes the file and then its row off the
event loop, each to its end (app/core/off_loop.py), and a cancellation comes after that work, past every handler the
finish has for an error. A finish cancelled while its file was written left the file on the disk with no row pointing
at it, and no sweep looks for such a file. It is removed now; a file whose row was written is kept. Without the row,
the session and its staged chunks stay: the finish asked again stores the file, once, and otherwise the sweep takes
them. With it, the session is gone in the same transaction: a finish asked again finds none and stores nothing twice.

A finish refused for a permission (a 403) is not a corrupt upload either: its session and staged chunks stay, for the
finish asked again or the sweep. The file it had assembled from them stayed on the disk with no row pointing at it; it
is removed now, as on every other failure of the finish.

Each upload is opened as the session open makes one (its name sealed, as a Standard vault's is) and its one chunk
staged, sealed, as the chunk route stages it; the finish runs through the real code, its storage under a temporary
folder. What is not its subject is stood in for: the transfer slot and its second look at the token, the same-name
lock (Redis), the live events.
"""
import asyncio
import secrets
import threading
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import event, text

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_deleting_an_account_in_a_case_pg import _person, pg_url  # noqa: E402,F401
from test_upload_link_finish_pg import _session, _staging, world  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.authorization import PermissionDeniedError, PermissionService  # noqa: E402
from app.core.security import encrypt_object_field, name_blind_index  # noqa: E402
from app.core.upload_chunk_crypto import seal_stream_to_file  # noqa: E402
from app.services import vault_service as vs  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]
MIB = 1024 ** 2


@pytest.fixture
def signed_in(world, monkeypatch):  # noqa: F811
    monkeypatch.setattr(api, "broadcast_event", lambda *a, **k: None)
    monkeypatch.setattr(api, "_admitted_again",
                        lambda db, token, vid, *a, **k: (db.get(m.User, world.owner), db.get(m.Vault, vid)))
    monkeypatch.setattr(api, "_web_upload_name_lock", lambda *a, **k: None)
    monkeypatch.setattr(api, "_release_web_upload_name", lambda *a, **k: None)
    with world.engine.begin() as c:
        world.owner = _person(c, "ada-" + secrets.token_hex(3))
    db = _session(world)
    try:
        world.vault = vs.VaultService(db, PermissionService(db)).create_vault(
            name="files-" + secrets.token_hex(4), owner=db.get(m.User, world.owner), description="Files",
            vault_type="standard", size_limit=16 * MIB).id
    finally:
        db.close()
    return world


def _open(w, size):
    """An upload of ``size`` bytes opened into the vault, with its one chunk staged. Its session id."""
    sid, now, name = uuid.uuid4(), datetime.utcnow(), secrets.token_hex(4) + ".bin"
    db = _session(w)
    try:
        db.add(m.ChunkedUploadSession(
            id=sid, vault_id=w.vault, user_id=w.owner, filename=None, mime_type=None,
            enc_name=encrypt_object_field(w.vault, sid, name, "name"), enc_mime=None,
            name_bi=name_blind_index(w.vault, name), total_size=size, total_chunks=1, chunks_received=1,
            bytes_received=size, folder_id=None, temp_credential_id=None, created_at=now, last_chunk_at=now,
            expires_at=now + timedelta(hours=1), status="active"))
        db.commit()
    finally:
        db.close()
    staged = _staging(w, sid)
    staged.mkdir(parents=True)

    async def body():
        yield secrets.token_bytes(size)
    run_coroutine(seal_stream_to_file(body(), staged / "chunk_000000", size, sid, 0))
    return sid


async def _no_body():
    raise ValueError("no body")


REQUEST = SimpleNamespace(headers={"authorization": "Bearer t"}, client=None, state=SimpleNamespace(), json=_no_body)


async def _admit():
    return None


def _finishing(w, sid, db):
    return api._complete_chunked_upload(w.vault, sid, REQUEST, db.get(m.User, w.owner), db, None, _admit)


def _finish(w, sid):
    db = _session(w)
    try:
        return run_coroutine(_finishing(w, sid, db))
    finally:
        db.close()


def _state(w):
    """The vault's files and sessions, as another connection sees them, and the files on the disk."""
    with w.engine.connect() as c:
        files = c.execute(text("SELECT size_bytes, storage_path FROM files WHERE vault_id = :i"),
                          {"i": w.vault}).all()
        sessions = dict(c.execute(text("SELECT id, status FROM chunked_upload_sessions WHERE vault_id = :i"),
                                  {"i": w.vault}).all())
    blobs = {p.relative_to(w.storage).as_posix() for p in w.storage.rglob("*")
             if p.is_file() and p.relative_to(w.storage).parts[0] != "_uploads"}
    return SimpleNamespace(sizes=sorted(size for size, _ in files), paths={path for _, path in files},
                           sessions=sessions, blobs=blobs)


def test_a_finish_stores_the_file(signed_in):
    """The finish as it runs uncancelled, through the same stand-ins: the file stored, its session gone."""
    sid = _open(signed_in, 1000)
    assert _finish(signed_in, sid)["size"] == 1000
    after = _state(signed_in)
    assert (after.sizes, after.sessions, after.blobs == after.paths) == ([1000], {}, True), after
    assert not _staging(signed_in, sid).exists()


@pytest.mark.parametrize("where", ["while its file is written", "while its row is written"])
def test_a_finish_cancelled_keeps_no_file_without_its_row(signed_in, monkeypatch, where):
    w = signed_in
    sid = _open(w, 1000)
    method = "upload_file_streaming" if where == "while its file is written" else "finalize_streaming_upload"
    reached, go = threading.Event(), threading.Event()
    original = getattr(vs.VaultService, method)

    def held(service, *args, **kwargs):
        reached.set()
        assert go.wait(30), "never let go"
        return original(service, *args, **kwargs)

    async def cancelled():
        db = _session(w)
        try:
            task = asyncio.create_task(_finishing(w, sid, db))
            assert await asyncio.to_thread(reached.wait, 30), "the finish never came to where it is cancelled"
            task.cancel()
            go.set()
            try:
                return await task
            except asyncio.CancelledError:
                return "cancelled"
        finally:
            db.close()
    with monkeypatch.context() as hold:
        hold.setattr(vs.VaultService, method, held)
        assert run_coroutine(cancelled()) == "cancelled"
    after = _state(w)
    # No file without its row, and no row without its file.
    assert after.blobs == after.paths, (after.blobs, after.paths)
    assert _staging(w, sid).exists()
    if where == "while its file is written":
        assert (after.sizes, after.sessions) == ([], {sid: "active"}), after
        # Asked again, the finish stores the file, once.
        assert _finish(w, sid)["size"] == 1000
        done = _state(w)
        assert (done.sizes, done.sessions) == ([1000], {}), done
    else:
        assert (after.sizes, after.sessions) == ([1000], {}), after
        with pytest.raises(api.HTTPException) as answer:            # asked again: there is no upload to finish
            _finish(w, sid)
        assert answer.value.status_code == 404 and _state(w).sizes == [1000]
        db = _session(w)
        try:
            api._sweep_orphaned_upload_chunks(db, vault_id=w.vault)
        finally:
            db.close()
        done = _state(w)
        assert (done.sizes, done.sessions) == ([1000], {}), done
        assert not _staging(w, sid).exists()
    assert done.blobs == done.paths, (done.blobs, done.paths)


def test_a_stored_file_is_never_answered_busy_for_a_connection_on_the_event_loop(signed_in, monkeypatch):
    """Once the file's row is committed the finish takes no database connection on the event loop, where one is not
    waited for: with none free it was answered busy, and asked again it stored the file a second time. Mutation: the
    audit written on the loop: caught."""
    w = signed_in
    sid, stored, taken = _open(w, 1000), threading.Event(), []
    original = vs.VaultService.finalize_streaming_upload

    def finalized(service, *args, **kwargs):
        done = original(service, *args, **kwargs)
        stored.set()
        return done

    def checked_out(*_args):
        if stored.is_set():
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                return
            taken.append("on the loop")
    monkeypatch.setattr(vs.VaultService, "finalize_streaming_upload", finalized)
    event.listen(w.engine, "checkout", checked_out)
    try:
        assert _finish(w, sid)["size"] == 1000
    finally:
        event.remove(w.engine, "checkout", checked_out)
    assert stored.is_set() and taken == []


def _denied(*args, **kwargs):
    raise PermissionDeniedError("Scope does not permit this folder")


@pytest.mark.parametrize("where", ["as its file is started", "as its row is written"])
def test_a_finish_refused_for_a_permission_keeps_no_file_without_its_row(signed_in, monkeypatch, where):
    w = signed_in
    sid = _open(w, 1000)
    with monkeypatch.context() as refused:
        if where == "as its file is started":
            refused.setattr(vs.VaultService, "upload_file_streaming", _denied)      # before any file is written
        else:
            refused.setattr(vs, "_seal_file_checksum", _denied)                     # in finalize, the file written
        with pytest.raises(api.HTTPException) as answer:
            _finish(w, sid)
    assert answer.value.status_code == 403, answer.value.detail
    after = _state(w)
    # No file without its row, and none stored.
    assert (after.sizes, after.blobs) == ([], set()), (after.sizes, after.blobs)
    # The session and its staged chunks stay.
    assert after.sessions == {sid: "active"} and _staging(w, sid).exists(), after.sessions
    # Asked again, the finish stores the file, once.
    assert _finish(w, sid)["size"] == 1000
    done = _state(w)
    assert (done.sizes, done.sessions) == ([1000], {}), done
    assert done.blobs == done.paths, (done.blobs, done.paths)
