"""A signed-in resumable upload's finish, cancelled, on a real PostgreSQL in a throwaway container (docker;
POST /vaults/{vault_id}/uploads/{session_id}/complete, _complete_chunked_upload in app/api/api_server.py).

When the server stops, it cancels the requests it is answering. The finish writes the file and then its row off the
event loop, each to its end (app/core/off_loop.py), and a cancellation comes after that work, past every handler the
finish has for an error. A finish cancelled while its file was written left the file on the disk with no row pointing
at it, and no sweep looks for such a file. It is removed now; a file whose row was written is kept. Without the row,
the session and its staged chunks stay: the finish asked again stores the file, once, and otherwise the sweep takes
them. With it, the session is completed in the same transaction, its names cleared, and kept as long as an upload can be
resumed: a finish asked again, or one that overlaps the first, is answered with the file that was stored and stores
nothing twice. A session cancelled before that transaction stores no file, and a cancel of one it completed is told of
its file.

A finish refused for a permission (a 403) is not a corrupt upload either: its session and staged chunks stay, for the
finish asked again or the sweep. The file it had assembled from them stayed on the disk with no row pointing at it; it
is removed now, as on every other failure of the finish.

Each upload is opened as the session open makes one (its name sealed, as a Standard vault's is) and its one chunk
staged, sealed, as the chunk route stages it; the finish runs through the real code, its storage under a temporary
folder. What is not its subject is stood in for: the transfer slot and its second look at the token, the same-name
lock (Redis), the live events.
"""
import asyncio
import inspect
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
from _pieces_removed import to_the_end  # noqa: E402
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


def _finishing(w, sid, db, finish=api._complete_chunked_upload, user=None):
    return finish(w.vault, sid, REQUEST, user or db.get(m.User, w.owner), db, None, None,
                  *([_admit, []] if finish is api._complete_chunked_upload else []))


def _finish(w, sid, **how):
    db = _session(w)
    try:
        return run_coroutine(to_the_end(_finishing(w, sid, db, **how)))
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
    """The finish as it runs uncancelled, through the same stand-ins: the file stored, its session completed with none
    of the names it held."""
    sid = _open(signed_in, 1000)
    assert _finish(signed_in, sid)["size"] == 1000
    after = _state(signed_in)
    assert (after.sizes, after.sessions, after.blobs == after.paths) == ([1000], {sid: "completed"}, True), after
    assert not _staging(signed_in, sid).exists()
    with signed_in.engine.connect() as c:
        held = c.execute(text("SELECT filename, mime_type, enc_name, enc_mime, name_bi, name_bi_candidates "
                              "FROM chunked_upload_sessions WHERE id = :i"), {"i": sid}).one()
    assert not any(held), held


def test_the_row_of_a_finished_upload_stays_as_long_as_an_upload_can_be_resumed(signed_in):
    """The finish's answer lost and the computer asleep until the next day: Resume is answered with the file. It stayed
    an hour, and the upload then showed as failed for good though its file was there. Mutation: an hour: caught."""
    w, kept = signed_in, api._chunk_session_ttl_hours()
    assert kept > 2
    sid = _open(w, 1000)
    _finish(w, sid)

    def swept():
        db = _session(w)
        try:
            run_coroutine(api._sweep_orphaned_upload_chunks(db, vault_id=w.vault))
        finally:
            db.close()
        return _state(w)
    assert swept().sessions == {sid: "completed"}

    def older_by(minutes):
        with w.engine.begin() as c:
            c.execute(text("UPDATE chunked_upload_sessions SET completed_at = completed_at - :m * interval '1 minute'"),
                      {"m": minutes})
    older_by(kept * 60 - 5)
    assert swept().sessions == {sid: "completed"} and _finish(w, sid)["already_completed"]
    older_by(10)
    after = swept()
    assert (after.sessions, after.sizes) == ({}, [1000]), after


def _held_in(monkeypatch, method, reached, go):
    original = getattr(vs.VaultService, method)

    def held(service, *args, **kwargs):
        reached.release()
        assert go.wait(60), "never let go"
        return original(service, *args, **kwargs)
    monkeypatch.setattr(vs.VaultService, method, held)


def _beside(w, sid, out):
    def finish():
        try:
            out.append(_finish(w, sid))
        except api.HTTPException as refused:
            out.append(refused)
    thread = threading.Thread(target=finish)
    thread.start()
    return thread


def test_two_finishes_of_one_upload_at_once_store_one_file(signed_in, monkeypatch):
    """Both have written their file before either writes its row: the second is answered with the first's file, and its
    own is removed. Mutation: the session deleted unlocked, as it was: caught (the first file replaced by the second,
    which has another id)."""
    w = signed_in
    sid, reached, go, out = _open(w, 1000), threading.Semaphore(0), threading.Event(), []
    with monkeypatch.context() as hold:
        _held_in(hold, "finalize_streaming_upload", reached, go)
        both = [_beside(w, sid, out) for _ in range(2)]
        assert reached.acquire(timeout=60) and reached.acquire(timeout=60)
        go.set()
        for thread in both:
            thread.join(60)
    after = _state(w)
    assert len(out) == 2 and {a["id"] for a in out} == {str(_file_id(w))}, out
    assert sorted(bool(a.get("already_completed")) for a in out) == [False, True], out
    assert (after.sizes, after.sessions, after.blobs == after.paths) == ([1000], {sid: "completed"}, True), after


def test_a_finish_whose_parts_went_with_another_finish_is_answered_with_its_file(signed_in, monkeypatch):
    """The second comes to its staged chunks after the first stored the file and removed them. It marked the upload
    failed and answered a server error. Mutation: no look at what became of the upload: caught."""
    w = signed_in
    sid, reached, go, out = _open(w, 1000), threading.Semaphore(0), threading.Event(), []
    with monkeypatch.context() as hold:
        _held_in(hold, "upload_file_streaming", reached, go)
        late = _beside(w, sid, out)
        assert reached.acquire(timeout=60)
        hold.undo()
        first = _finish(w, sid)
        go.set()
        late.join(60)
    assert [a["id"] for a in out] == [first["id"]] and out[0]["already_completed"]
    after = _state(w)
    assert (after.sizes, after.sessions, after.blobs == after.paths) == ([1000], {sid: "completed"}, True), after


@pytest.mark.parametrize("refusal", [(409, "A file of this name already exists"), (413, "No room left")])
def test_a_finish_refused_for_what_another_finish_of_its_upload_stored_is_answered_with_that_file(
        signed_in, monkeypatch, refusal):
    """The other finish commits after this one looked at the upload and before it looks at the name, the id and the
    room: what is in its way is the upload's own file. Refused for anything else, it stays refused. Mutation: the
    refusal passed on: caught."""
    w, route = signed_in, inspect.unwrap(api.complete_chunked_upload)
    sid, stored = _open(w, 1000), []
    look = api._reject_unreplaceable_upload

    def refused(*args, **kwargs):
        monkeypatch.setattr(api, "_reject_unreplaceable_upload", look)
        stored.append(_finish(w, sid))
        raise api.HTTPException(*refusal)
    monkeypatch.setattr(api, "_reject_unreplaceable_upload", refused)
    again = _finish(w, sid, finish=route)
    assert again["already_completed"] and again["id"] == stored[0]["id"]
    after = _state(w)
    assert (after.sizes, after.sessions, after.blobs == after.paths) == ([1000], {sid: "completed"}, True), after

    def in_the_way(*args, **kwargs):
        raise api.HTTPException(*refusal)
    monkeypatch.setattr(api, "_reject_unreplaceable_upload", in_the_way)
    other = _open(w, 1000)
    with pytest.raises(api.HTTPException) as answer:
        _finish(w, other, finish=route)
    assert (answer.value.status_code, answer.value.detail) == refusal and _state(w).sessions[other] == "active"


def test_a_temporary_credential_is_not_told_what_its_file_is_called_now(signed_in):
    """Its finish asked again, after the file was given another name where the credential may not look."""
    w = signed_in
    sid, cred = _open(w, 1000), uuid.uuid4()
    first = _finish(w, sid)
    with w.engine.begin() as c:
        c.execute(text("UPDATE chunked_upload_sessions SET temp_credential_id = :c"), {"c": cred})
    db = _session(w)
    try:
        row = db.get(m.ChunkedUploadSession, sid)
        person, credential = db.get(m.User, w.owner), SimpleNamespace(_temp_cred_id=cred)
        assert api._finished_upload(db, w.vault, person, row)["name"] == first["name"] is not None
        assert api._finished_upload(db, w.vault, credential, row) == {
            "id": first["id"], "name": None, "size": 1000, "mime_type": None, "already_completed": True}
    finally:
        db.close()


@pytest.mark.parametrize("ending", ["a failure", "the credential's end"])
def test_no_other_ending_is_written_over_a_finished_upload(signed_in, ending):
    """Each read the upload as active before the finish committed. Mutations: the row marked failed without being read
    again, and the credential's uploads cancelled as they were read: caught (the finish asked again is refused)."""
    w = signed_in
    sid, cred = _open(w, 1000), uuid.uuid4()
    late = _session(w)
    try:
        read = late.get(m.ChunkedUploadSession, sid)
        assert read.status == "active"
        first = _finish(w, sid)
        with w.engine.begin() as c:
            c.execute(text("UPDATE chunked_upload_sessions SET temp_credential_id = :c"), {"c": cred})
        if ending == "a failure":
            api.fail_chunk_session(late, read, _staging(w, sid), ValueError("its parts are gone"))
        else:
            api._cancel_the_credentials_uploads(late, cred)
            late.commit()
    finally:
        late.close()
    assert _state(w).sessions == {sid: "completed"}
    with w.engine.begin() as c:
        c.execute(text("UPDATE chunked_upload_sessions SET temp_credential_id = NULL"))
    assert _finish(w, sid)["id"] == first["id"]


def test_the_end_of_a_credential_cancels_the_uploads_it_has_open(signed_in):
    w, cred = signed_in, uuid.uuid4()
    its, others = _open(w, 1000), _open(w, 1000)
    with w.engine.begin() as c:
        c.execute(text("UPDATE chunked_upload_sessions SET temp_credential_id = :c WHERE id = :i"), {"c": cred, "i": its})
    db = _session(w)
    try:
        api._cancel_the_credentials_uploads(db, cred)
        db.commit()
    finally:
        db.close()
    assert _state(w).sessions == {its: "cancelled", others: "active"}


def test_a_sweep_that_read_an_upload_before_it_was_finished_keeps_its_row(signed_in):
    """An operator clears idle uploads while one of them is finished. Mutation: the row deleted whatever it is by then:
    caught."""
    w = signed_in
    sid = _open(w, 1000)
    first = []

    class Late:
        """The session of the sweep, which finishes the upload between the sweep's look at it and its deletion."""
        def __init__(self, db):
            self._db = db

        def __getattr__(self, name):
            return getattr(self._db, name)

        def query(self, what):
            if what is m.ReceiverUploadSession and not first:
                first.append(_finish(w, sid))
            return self._db.query(what)
    db = _session(w)
    try:
        run_coroutine(api._sweep_orphaned_upload_chunks(Late(db), idle_minutes=0, vault_id=w.vault))
    finally:
        db.close()
    assert first and _state(w).sessions == {sid: "completed"}


def _file_id(w):
    with w.engine.connect() as c:
        return c.execute(text("SELECT id FROM files WHERE vault_id = :i"), {"i": w.vault}).scalar_one()


def _cancel(w, sid):
    route = inspect.unwrap(api.cancel_chunked_upload)
    db = _session(w)
    try:
        return run_coroutine(to_the_end(route(w.vault, sid, REQUEST, current_user=db.get(m.User, w.owner), db=db,
                                               x_vault_password=None)))
    finally:
        db.close()


@pytest.mark.parametrize("method", ["upload_file_streaming", "finalize_streaming_upload"])
def test_an_upload_cancelled_while_its_finish_runs_stores_no_file(signed_in, monkeypatch, method):
    """Told "cancelled", the person found the file stored. Mutation: the session's row not looked at again: caught."""
    w = signed_in
    sid, reached, go, out = _open(w, 1000), threading.Semaphore(0), threading.Event(), []
    with monkeypatch.context() as hold:
        _held_in(hold, method, reached, go)
        finishing = _beside(w, sid, out)
        assert reached.acquire(timeout=60)
        assert _cancel(w, sid)["message"] == "Upload cancelled"
        go.set()
        finishing.join(60)
    assert [(a.status_code, a.detail) for a in out] == [(409, "Upload session is cancelled")], out
    after = _state(w)
    assert (after.sizes, after.sessions, after.blobs) == ([], {sid: "cancelled"}, set()), after


def test_a_cancel_of_a_finished_upload_is_told_of_its_file_which_stays(signed_in):
    """It was told the upload is not there, which the page shows as cancelled. Once the file is deleted there is nothing
    to tell of."""
    w = signed_in
    sid = _open(w, 1000)
    first = _finish(w, sid)
    with pytest.raises(api.HTTPException) as answer:
        _cancel(w, sid)
    after = _state(w)
    assert answer.value.status_code == 409 and (after.sizes, after.sessions) == ([1000], {sid: "completed"})
    assert (answer.value.detail["code"], answer.value.detail["file_id"]) == ("already_stored", first["id"])
    with w.engine.begin() as c:
        c.execute(text("DELETE FROM files WHERE id = :i"), {"i": first["id"]})
    with pytest.raises(api.HTTPException) as answer:
        _cancel(w, sid)
    assert answer.value.status_code == 404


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
        assert run_coroutine(to_the_end(cancelled())) == "cancelled"
    after = _state(w)
    # No file without its row, and no row without its file.
    assert after.blobs == after.paths, (after.blobs, after.paths)
    assert _staging(w, sid).exists() == (where == "while its file is written")
    if where == "while its file is written":
        assert (after.sizes, after.sessions) == ([], {sid: "active"}), after
        # Asked again, the finish stores the file, once.
        assert _finish(w, sid)["size"] == 1000
        done = _state(w)
        assert (done.sizes, done.sessions) == ([1000], {sid: "completed"}), done
    else:
        assert (after.sizes, after.sessions) == ([1000], {sid: "completed"}), after
        again = _finish(w, sid)                                     # asked again: the file that is there
        assert again["already_completed"] and again["size"] == 1000 and again["id"] == str(_file_id(w))
        assert _state(w).sizes == [1000]
        db = _session(w)
        try:
            run_coroutine(api._sweep_orphaned_upload_chunks(db, vault_id=w.vault))
        finally:
            db.close()
        done = _state(w)
        assert (done.sizes, done.sessions) == ([1000], {sid: "completed"}), done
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
    assert (done.sizes, done.sessions) == ([1000], {sid: "completed"}), done
    assert done.blobs == done.paths, (done.blobs, done.paths)
