"""An upload link's finish on a real PostgreSQL in a throwaway container (docker; POST
/receivers/{token}/upload-session/{session_id}/complete, receiver_complete_upload in app/api/api_server.py).

An upload through a link reserves its declared size on the link when it opens (the link's reserved_bytes), and the
binding of its session to the link marks that reservation as still held: the cleaner's sweep gives back what a binding
still marks (_sweep_orphaned_upload_chunks). The finish gives it back with the binding, once, whether it stores the
file or fails at any point: a finish that failed used to give the bytes back and keep the binding, so the sweep gave
them back a second time, taking the room another upload on the link still held. With two uploads open, the second's
reservation shows it: a second refund leaves less than the second's size, which the floor at 0 does not hide.

The link's count of uploads is added to in the transaction that writes the file's row, with the link's row locked
after the vault's and read again under the lock (_count_the_upload). Two finishes of one link at once used to read the
count before either wrote it, and both wrote the same number: two uploads counted as one, and an upload that should
have been the link's last let one more in. Each of two finishes is held at a point of its own, in either order: at
the commit that writes its count, or before its file's row; the other runs meanwhile, to its end or until it waits
for a lock. Both count, and the one past the link's limit is refused and keeps nothing.

A finish cancelled (the server stopping cancels the request) while its file is written lets the work run to its end
and is cancelled after it: the file was left on the disk with no row pointing at it, which no sweep looks for. It is
removed now; a file whose row was written is kept, and the session stays for the finish asked again, or the sweep.

A session row the sweep read can be gone before the sweep deletes it: an ended link's vault deleted once it holds
nothing (app/core/emptied_link_vaults.py) deletes the link's sessions with it. Each refund the sweep makes commits,
which expires every row it read, so the sweep came to such a row with nothing to read, and the delete it then asked
for failed its run: the whole commit that prunes the run's rows, or, when it came before another link's refund, that
refund, whose bytes stayed taken. It deletes each row by its id now; a row already gone deletes nothing.

Each upload is opened as the session open makes one (its size reserved, its session bound to the link) and its one
chunk staged, sealed, as the chunk route stages it; the finish runs through the real route, its storage under a
temporary folder.
"""
import asyncio
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _pieces_removed import to_the_end  # noqa: E402
from test_deleting_an_account_in_a_case_pg import _person, pg_url  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.core import emptied_link_vaults  # noqa: E402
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

    async def acquire(self, *_whose, **_what):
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
        return "ok", run_coroutine(to_the_end(api.receiver_complete_upload(link.token, sid, request, db=db)))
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
        run_coroutine(api._sweep_orphaned_upload_chunks(db, vault_id=link.vault))
    finally:
        db.close()


def _fails(*args, **kwargs):
    raise RuntimeError("the database connection was lost")


def _fails_after(done):
    """``done``, and then the failure: what it wrote is committed, and what comes after it is not done."""
    def broken(*args, **kwargs):
        done(*args, **kwargs)
        _fails()
    return broken


# Where a finish fails: in the file's row, inside the real finalize with the vault's row locked (a failure that is
# not a refusal for room); in the file's deadline, decided in the same transaction as its row (asked of every finish,
# also where the deployment keeps nothing after a link ends); and after the file is stored, once its reservation is
# given back, as its session is deleted.
REFUSED = (500, "Failed to finalize the upload.")
FAILURES = {
    "in the file's row": ((vs, "_seal_file_checksum"), _fails, REFUSED),
    "in the file's deadline": ((api.upload_link_deadlines, "for_upload"), _fails, REFUSED),
    "after the file is stored": ((api, "_receiver_refund_upload"), _fails_after(api._receiver_refund_upload), "ok"),
}


@pytest.mark.parametrize("where", sorted(FAILURES))
def test_a_finish_that_fails_gives_its_reservation_back_once(world, monkeypatch, where):
    (owner, name), failing, answer = FAILURES[where]
    link = _link(world)
    a, b = _open(world, link, 1000), _open(world, link, 5000)
    assert _state(world, link).reserved == 6000
    with monkeypatch.context() as broken:
        broken.setattr(owner, name, failing)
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


def test_two_finishes_of_one_upload_at_once_store_one_file_and_count_one(world, monkeypatch):
    """Both have written their file before either writes its row: one is stored, and counted once on the link.
    Mutation: the upload not ended with the file's row: caught (two files)."""
    link = _link(world)
    a, b = _open(world, link, 1000), _open(world, link, 5000)
    reached, go, out = threading.Semaphore(0), threading.Event(), []
    original = vs.VaultService.finalize_streaming_upload

    def held(service, *args, **kwargs):
        reached.release()
        assert go.wait(60), "never let go"
        return original(service, *args, **kwargs)
    with monkeypatch.context() as hold:
        hold.setattr(vs.VaultService, "finalize_streaming_upload", held)
        both = [threading.Thread(target=lambda: out.append(_finish(world, link, a))) for _ in range(2)]
        for thread in both:
            thread.start()
        assert reached.acquire(timeout=60) and reached.acquire(timeout=60)
        go.set()
        for thread in both:
            thread.join(60)
    after = _state(world, link)
    # The second is told so in words for the person at the link, not in the server's.
    assert sorted(str(status) for status, _ in out) == ["409", "ok"], out
    assert dict(out)[409] == "This upload has already ended.", out
    assert (after.sizes, after.count, after.reserved, after.bound) == ([1000], 1, 5000, {b}), (
        out, after)
    assert after.blobs == after.paths, (after.blobs, after.paths)


def test_a_finish_whose_parts_another_finish_removed_is_told_the_upload_has_ended(world, monkeypatch):
    """The second finish is about to read the parts when the first stores the file and removes them. Mutation: that
    case not told from a failure: caught (500)."""
    link = _link(world)
    a = _open(world, link, 1000)
    original, calls, first = vs.VaultService.upload_file_streaming, [], []

    def meanwhile(service, *args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            other = threading.Thread(target=lambda: first.append(_finish(world, link, a)[0]))
            other.start()
            other.join(60)
        return original(service, *args, **kwargs)
    with monkeypatch.context() as hold:
        hold.setattr(vs.VaultService, "upload_file_streaming", meanwhile)
        second = _finish(world, link, a)
    after = _state(world, link)
    assert first == ["ok"] and second == (409, "This upload has already ended."), (first, second)
    assert (after.sizes, after.count, after.reserved, after.bound) == ([1000], 1, 0, set()), after
    assert after.blobs == after.paths, (after.blobs, after.paths)


def _expire(world, *sids):
    with world.engine.begin() as c:
        for sid in sids:
            c.execute(text("UPDATE chunked_upload_sessions SET expires_at = :t WHERE id = :i"),
                      {"t": datetime.utcnow() - timedelta(hours=1), "i": sid})


def _emptied_during_the_sweep(world, monkeypatch, link, ours):
    """Once the sweep has given back the first of ``ours``' reservations, ``link`` (revoked, its vault holding nothing)
    goes with its vault, from another connection, as an emptied link's vault goes. What that answered.

    The link is ended as a revocation ends it where what links receive is kept 10 days after they end: revoked,
    given those days as its retention and marked as given them (upload_link_deadlines._expiry_on). Only such a link's
    vault goes (app/core/emptied_link_vaults.py)."""
    monkeypatch.setattr(api.receiver_policy, "keep_days_after_close", lambda blob: 10)
    with world.engine.begin() as c:
        c.execute(text("UPDATE receivers SET revoked = true, retention_days = 10, keep_days_applied = true "
                       "WHERE id = :i"), {"i": link.id})
    refund, went = api._receiver_refund_upload, []

    def given_back(db, receiver_id, session_id, size):
        done = refund(db, receiver_id, session_id, size)
        if session_id in ours and not went:
            other = _session(world)
            try:
                went.append(emptied_link_vaults.remove_if_emptied(other, link.id))
            finally:
                other.close()
        return done
    monkeypatch.setattr(api, "_receiver_refund_upload", given_back)
    return went


def _gone(world, link):
    with world.engine.connect() as c:
        return (c.execute(text("SELECT count(*) FROM receivers WHERE id = :i"), {"i": link.id}).scalar(),
                c.execute(text("SELECT count(*) FROM vaults WHERE id = :i"), {"i": link.vault}).scalar()) == (0, 0)


def test_the_sweep_skips_the_sessions_of_a_link_whose_vault_went_while_it_ran(world, monkeypatch):
    """Two expired uploads of one link, swept by the link's vault: the vault goes after the first's refund, with both
    rows. The sweep ends without an error, and their staged chunks are removed."""
    link = _link(world)
    a, b = _open(world, link, 1000), _open(world, link, 2000)
    _expire(world, a, b)
    went = _emptied_during_the_sweep(world, monkeypatch, link, {a, b})
    db = _session(world)
    try:
        swept = run_coroutine(api._sweep_orphaned_upload_chunks(db, vault_id=link.vault))
    finally:
        db.close()
    assert went == [True] and _gone(world, link), went
    assert (swept["rows_pruned"], swept["dirs_removed"]) == (0, 2), swept
    assert not _staging(world, a).exists() and not _staging(world, b).exists()


def test_a_sweep_whose_run_meets_a_row_gone_still_prunes_the_rest(world, monkeypatch):
    """A sweep of the whole deployment: one link's expired upload, and another's, whose link has ended and whose vault
    goes after the first of the two refunds, whichever it is. The first link's upload is given back once and pruned with
    its staged chunks, and the gone one's chunks are removed too."""
    kept, emptied = _link(world), _link(world)
    k, e = _open(world, kept, 2000), _open(world, emptied, 1000)
    _expire(world, k, e)
    went = _emptied_during_the_sweep(world, monkeypatch, emptied, {k, e})
    db = _session(world)
    try:
        run_coroutine(api._sweep_orphaned_upload_chunks(db))
    finally:
        db.close()
    assert went == [True] and _gone(world, emptied), went
    after = _state(world, kept)
    assert (after.reserved, after.bound, after.sessions) == (0, set(), {}), after
    assert not _staging(world, k).exists() and not _staging(world, e).exists()


@pytest.mark.parametrize("where", ["while its file is written", "while its row is written"])
def test_a_finish_cancelled_keeps_no_file_without_its_row(world, monkeypatch, where):
    link = _link(world)
    a = _open(world, link, 1000)
    method = "upload_file_streaming" if where == "while its file is written" else "finalize_streaming_upload"
    reached, go = threading.Event(), threading.Event()
    original = getattr(vs.VaultService, method)

    def held(service, *args, **kwargs):
        reached.set()
        assert go.wait(30), "never let go"
        return original(service, *args, **kwargs)
    request = SimpleNamespace(headers={}, client=None, state=SimpleNamespace())

    async def cancelled():
        db = _session(world)
        try:
            task = asyncio.create_task(api.receiver_complete_upload(link.token, a, request, db=db))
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
    after = _state(world, link)
    # No file without its row, and no row without its file.
    assert after.blobs == after.paths, (after.blobs, after.paths)
    # The session, its binding and its reservation stay; with the file's row they went, as in any finish.
    ended = where == "while its row is written"
    assert (after.sessions, after.bound, after.reserved) == (({}, set(), 0) if ended else ({a: "active"}, {a}, 1000))
    if not ended:
        assert (after.sizes, after.count, after.total) == ([], 0, 0)
        # Asked again, the finish stores the file, once.
        assert _finish(world, link, a)[0] == "ok"
        done = _state(world, link)
        assert (done.sizes, done.count, done.reserved, done.bound) == ([1000], 1, 0, set())
    else:
        assert (after.sizes, after.count, after.total) == ([1000], 1, 1000)
        # Asked again, the finish stores nothing more.
        assert _finish(world, link, a)[0] in (404, 409)
        done = _state(world, link)
        assert (done.sizes, done.count, done.reserved, done.bound) == ([1000], 1, 0, set())
        assert not _staging(world, a).exists()
    assert done.blobs == done.paths, (done.blobs, done.paths)


class _Side(threading.Thread):
    """One finish, with a session and a connection of its own; ``outcome`` is its answer, or what it raised."""

    def __init__(self, world, link, sid, hold=None):
        super().__init__(daemon=True)
        self.world, self.link, self.sid, self.hold, self.outcome = world, link, sid, hold, None

    def run(self):
        engine = create_engine(self.world.url)
        db = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        if self.hold is not None:
            self.hold.on(db)
        try:
            self.outcome = _finish(self.world, self.link, self.sid, db)
        except Exception as failed:  # noqa: BLE001 -- what the test is about
            self.outcome = ("failed", f"{type(failed).__name__}: {str(failed)[:300]}")
        finally:
            self.hold and self.hold.held.set()      # it ended: there is nothing more to hold it at
            db.close()
            engine.dispose()


class _AtTheCount:
    """Holds a finish at the commit of the transaction that writes the link's count, until let go. The finish writes
    the count before its file's row, with the file's deadline (a flush in that transaction): a flush that wrote it is
    remembered until the transaction ends."""

    def __init__(self, monkeypatch):
        self.held, self.go = threading.Event(), threading.Event()

    def on(self, db):
        def counting(session):
            return any(isinstance(o, m.Receiver) and inspect(o).attrs.upload_count.history.has_changes()
                       for o in session.dirty)

        @event.listens_for(db, "after_flush")
        def wrote(session, context):
            if counting(session):
                session.info["counted"] = True

        @event.listens_for(db, "after_rollback")
        def undone(session):
            session.info.pop("counted", None)

        @event.listens_for(db, "before_commit")
        def stop(session):
            counted = session.info.pop("counted", False) or counting(session)
            if counted and not self.held.is_set():
                self.held.set()
                assert self.go.wait(60), "never let go"


class _BeforeTheFile:
    """Holds the first finish that comes to its file's row (finalize, before any lock of it), until let go."""

    def __init__(self, monkeypatch):
        self.held, self.go = threading.Event(), threading.Event()
        finalize = vs.VaultService.finalize_streaming_upload

        def held(service, *args, **kwargs):
            if not self.held.is_set():
                self.held.set()
                assert self.go.wait(60), "never let go"
            return finalize(service, *args, **kwargs)
        monkeypatch.setattr(vs.VaultService, "finalize_streaming_upload", held)

    def on(self, db):
        pass


def _ends_or_waits(world, side):
    """Until ``side`` ends, or waits for a lock another transaction holds."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if not side.is_alive():
            return
        with world.engine.connect() as c:
            if c.execute(text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                              "AND datname = current_database()")).scalar():
                return
        time.sleep(0.05)
    raise AssertionError("the second finish neither ended nor waited for a lock")


@pytest.mark.parametrize("max_uploads", [2, 1])
@pytest.mark.parametrize("hold", [_AtTheCount, _BeforeTheFile], ids=["held at its count", "held before its file"])
def test_two_finishes_of_one_link_at_once_both_count_and_never_pass_its_limit(world, monkeypatch, hold, max_uploads):
    link = _link(world, max_uploads=max_uploads)
    a, b, c = _open(world, link, 1000), _open(world, link, 2000), _open(world, link, 4000)
    hold = hold(monkeypatch)
    first = _Side(world, link, a, hold)
    first.start()
    assert hold.held.wait(60) and first.is_alive(), f"the first finish ended before it was held: {first.outcome}"
    second = _Side(world, link, b)
    second.start()
    _ends_or_waits(world, second)
    hold.go.set()
    first.join(60)
    second.join(60)
    assert not first.is_alive() and not second.is_alive(), "a finish did not end"
    outcomes = [first.outcome, second.outcome]
    after = _state(world, link)
    # Both count; the one that would pass the limit is refused, as a link used up is.
    assert after.count == len(after.sizes) == max_uploads, (after.count, after.sizes, outcomes)
    assert sorted(str(o[0]) for o in outcomes) == (["ok", "ok"] if max_uploads == 2 else ["404", "ok"]), outcomes
    assert [o for o in outcomes if o[0] != "ok"] in ([], [(404, "This upload is not available.")]), outcomes
    # What was kept is what counts: each stored file with its blob, the vault's totals, no blob of the refused one.
    assert after.blobs == after.paths, (after.blobs, after.paths)
    assert (after.total, after.file_count) == (sum(after.sizes), len(after.sizes))
    # Each finish gave its reservation back once: only the third upload's is left. Neither left a session.
    assert (after.reserved, after.bound) == (4000, {c}), (after.reserved, after.bound)
    assert set(after.sessions) == {c}, after.sessions
    assert not _staging(world, a).exists() and not _staging(world, b).exists()
