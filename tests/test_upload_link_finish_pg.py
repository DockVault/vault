"""An upload link's finish on a real PostgreSQL in a throwaway container (docker; POST
/receivers/{token}/upload-session/{session_id}/complete, receiver_complete_upload in app/api/api_server.py).

An upload through a link reserves its declared size on the link when it opens (the link's reserved_bytes), and the
binding of its session to the link marks that reservation as still held: the cleaner's sweep gives back what a binding
still marks (_sweep_orphaned_upload_chunks). The finish gives it back with the binding, once, whether it stores the
file or fails at any point: a finish that failed used to give the bytes back and keep the binding, so the sweep gave
them back a second time, taking the room another upload on the link still held. With two uploads open, the second's
reservation shows it: a second refund leaves less than the second's size, which the floor at 0 does not hide.

Each upload is opened as the session open makes one (its size reserved, its session bound to the link) and its one
chunk staged, sealed, as the chunk route stages it; the finish runs through the real route, its storage under a
temporary folder.
"""
import secrets
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_deleting_an_account_in_a_case_pg import _person, pg_url  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.security import encrypt_object_field, name_blind_index  # noqa: E402
from app.core.upload_chunk_crypto import seal_stream_to_file  # noqa: E402
from app.services import vault_service as vs  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]
MIB = 1024 ** 2


class _Slots:
    """The anonymous finishes' transfer slots, always free: their admission is tested on its own, and here it would
    only make one finish wait for another."""

    async def acquire(self):
        return object()

    def release(self, slot):
        pass


@pytest.fixture
def world(pg_url, tmp_path, monkeypatch):  # noqa: F811
    storage = tmp_path / "storage"
    monkeypatch.setattr(settings, "file_storage_path", str(storage))
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.9")
    monkeypatch.setattr(api.receiver_policy, "public_receivers_enabled", lambda blob: True)
    monkeypatch.setattr(api, "receiver_transfer_admission", _Slots())
    monkeypatch.setattr(api, "_tell_receiver_owner", lambda *a, **k: None)
    engine = create_engine(pg_url)
    yield SimpleNamespace(url=pg_url, engine=engine, storage=storage)
    engine.dispose()


def _session(world):
    """A session as a request gets one (get_db's flags)."""
    return sessionmaker(bind=world.engine, autocommit=False, autoflush=False)()


def _link(world, max_uploads=None):
    """A new person's upload link, with its drop vault and its token."""
    token = secrets.token_urlsafe(24)
    with world.engine.begin() as c:
        owner = _person(c, "cy-" + secrets.token_hex(3))
    db = _session(world)
    try:
        drop = vs.VaultService(db, PermissionService(db)).create_vault(
            name="drop-" + secrets.token_hex(4), owner=db.get(m.User, owner), description="Upload link drop",
            vault_type="standard", size_limit=16 * MIB)
        receiver = m.Receiver(owner_id=owner, vault_id=drop.id, label="Signed pages", kind="standard",
                              token_hash=api._receiver_token_hash(token), token_len=len(token), secret_kind="none",
                              max_total_bytes=16 * MIB, max_uploads=max_uploads)
        db.add(receiver)
        db.commit()
        return SimpleNamespace(token=token, id=receiver.id, vault=drop.id, owner=owner)
    finally:
        db.close()


def _open(world, link, size, sent=None):
    """An upload of ``size`` bytes opened on the link, with its one chunk staged (``sent`` bytes, by default
    ``size``). Its session id."""
    sid, now, name = uuid.uuid4(), datetime.utcnow(), secrets.token_hex(4) + ".bin"
    db = _session(world)
    try:
        assert api._receiver_reserve_bytes(db, link.id, size, 0)
        db.add(m.ChunkedUploadSession(
            id=sid, vault_id=link.vault, user_id=link.owner, filename=None, mime_type=None,
            enc_name=encrypt_object_field(link.vault, sid, name, "name"), enc_mime=None,
            name_bi=name_blind_index(link.vault, name), total_size=size, total_chunks=1, chunks_received=1,
            bytes_received=size, folder_id=None, temp_credential_id=None, created_at=now, last_chunk_at=now,
            expires_at=now + timedelta(hours=1), status="active"))
        db.flush()
        db.add(m.ReceiverUploadSession(session_id=sid, receiver_id=link.id, secret_hash=None, client_ip="192.0.2.9"))
        db.commit()
    finally:
        db.close()
    staged = _staging(world, sid)
    staged.mkdir(parents=True)

    async def body():
        yield secrets.token_bytes(sent or size)
    run_coroutine(seal_stream_to_file(body(), staged / "chunk_000000", size, sid, 0))
    return sid


def _staging(world, sid):
    return world.storage / "_uploads" / str(sid)


def _finish(world, link, sid, db=None):
    """The finish, through the route: ("ok", its receipt), or (status, detail) when it is refused."""
    own = db is None
    db = _session(world) if own else db
    request = SimpleNamespace(headers={}, client=None, state=SimpleNamespace())
    try:
        return "ok", run_coroutine(api.receiver_complete_upload(link.token, sid, request, db=db))
    except api.HTTPException as refused:
        return refused.status_code, refused.detail
    finally:
        if own:
            db.close()


def _state(world, link):
    """The link, its vault and its sessions, as another connection sees them, and the blobs on the disk."""
    with world.engine.connect() as c:
        reserved, count = c.execute(text("SELECT reserved_bytes, upload_count FROM receivers WHERE id = :i"),
                                    {"i": link.id}).one()
        total, file_count = c.execute(text("SELECT total_size_bytes, file_count FROM vaults WHERE id = :i"),
                                      {"i": link.vault}).one()
        files = c.execute(text("SELECT size_bytes, storage_path FROM files WHERE vault_id = :i"),
                          {"i": link.vault}).all()
        sessions = dict(c.execute(text("SELECT id, status FROM chunked_upload_sessions WHERE vault_id = :i"),
                                  {"i": link.vault}).all())
        bound = set(c.execute(text("SELECT session_id FROM receiver_upload_sessions WHERE receiver_id = :i"),
                              {"i": link.id}).scalars())
    blobs = {p.relative_to(world.storage).as_posix() for p in world.storage.rglob("*")
             if p.is_file() and p.relative_to(world.storage).parts[0] != "_uploads"}
    return SimpleNamespace(reserved=reserved, count=count, total=total, file_count=file_count,
                           sizes=sorted(size for size, _ in files), paths={path for _, path in files},
                           sessions=sessions, bound=bound, blobs=blobs)


def _sweep(world, link, sid):
    """The cleaner's sweep over the link's vault, once ``sid``'s session is past its time."""
    with world.engine.begin() as c:
        c.execute(text("UPDATE chunked_upload_sessions SET expires_at = :t WHERE id = :i"),
                  {"t": datetime.utcnow() - timedelta(hours=1), "i": sid})
    db = _session(world)
    try:
        api._sweep_orphaned_upload_chunks(db, vault_id=link.vault)
    finally:
        db.close()


def _fails(*args, **kwargs):
    raise RuntimeError("the database connection was lost")


# Where a finish fails: in the file's row, inside the real finalize with the vault's row locked (a failure that is
# not a refusal for room), and after the file is stored, in what the finish writes about it.
FAILURES = {
    "in the file's row": ((vs, "_seal_file_checksum"), (500, "Failed to finalize the upload.")),
    "after the file is stored": ((api.upload_link_deadlines, "after_upload"), "ok"),
}


@pytest.mark.parametrize("where", sorted(FAILURES))
def test_a_finish_that_fails_gives_its_reservation_back_once(world, monkeypatch, where):
    (owner, name), answer = FAILURES[where]
    link = _link(world)
    a, b = _open(world, link, 1000), _open(world, link, 5000)
    assert _state(world, link).reserved == 6000
    with monkeypatch.context() as broken:
        broken.setattr(owner, name, _fails)
        outcome = _finish(world, link, a)
    assert (outcome[0] if answer == "ok" else outcome) == answer, outcome
    after = _state(world, link)
    stored = answer == "ok"
    # What the failure keeps: the file only when its row was committed, its blob with it; no blob without a row.
    assert after.sizes == ([1000] if stored else []), after.sizes
    assert after.blobs == after.paths, (after.blobs, after.paths)
    assert (after.total, after.file_count) == ((1000, 1) if stored else (0, 0))
    assert not _staging(world, a).exists()
    # Given back once: only the second upload's reservation is left, and the sweep does not give it back again.
    assert after.reserved == 5000, after.reserved
    _sweep(world, link, a)
    swept = _state(world, link)
    assert swept.reserved == 5000, f"the sweep gave the failed upload's 1000 bytes back again: {swept.reserved}"
    assert after.bound == {b}, after.bound
    assert a not in swept.sessions and swept.sessions.get(b) == "active", swept.sessions
    # The second upload is untouched, and gives its own back as it finishes.
    assert _finish(world, link, b)[0] == "ok"
    done = _state(world, link)
    assert (done.reserved, done.bound) == (0, set())
    assert done.sizes == sorted([5000] + ([1000] if stored else []))
    assert done.blobs == done.paths


def test_a_finish_refused_gives_its_reservation_back_once(world):
    """A refusal (an upload that sent fewer bytes than it declared at its open) gives back once as well, and keeps
    nothing."""
    link = _link(world)
    a, b = _open(world, link, 1000, sent=900), _open(world, link, 5000)
    status, detail = _finish(world, link, a)
    assert (status, detail["code"]) == (409, "size_mismatch"), detail
    after = _state(world, link)
    assert (after.sizes, after.blobs, after.total) == ([], set(), 0)
    assert a not in after.sessions and not _staging(world, a).exists()
    assert (after.reserved, after.bound) == (5000, {b})
    _sweep(world, link, b)
    assert _state(world, link).reserved == 0
