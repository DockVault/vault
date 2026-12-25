"""An upload whose finish meets a full disk keeps what was sent, on a real PostgreSQL in a throwaway container (docker;
_complete_chunked_upload and _receiver_finish in app/api/api_server.py).

A signed-in finish answered 500 and removed the pieces; an upload link's finish removed them and the upload on every
refusal, the 507 of a volume down to the free space it keeps too. Both answer 507 now, and the same finish asked again
stores the file once there is room. The disks here are full by a stand-in, the rest is the real route.
"""
import errno

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

import test_chunked_finish_cancelled_pg as mine
import test_upload_link_finish_pg as links
from test_chunked_finish_cancelled_pg import pg_url, signed_in, world  # noqa: F401
from test_upload_link_finish_pg import _staging

from app.api import api_server as api
from app.core import free_space
from app.services import streaming_upload, vault_service as vs

pytestmark = [pytest.mark.unit, pytest.mark.docker]


def _no_room(*args, **kwargs):
    raise OSError(errno.ENOSPC, "No space left on device")


def _database_full(*args, **kwargs):
    class DiskFull(Exception):
        pgcode = "53100"
    raise OperationalError("INSERT", {}, DiskFull("could not extend file"))


def _down_to_the_floor(*args, **kwargs):
    return free_space.Room(free=1, floor=2, total=3)


FULL = {
    "the disk, as the file is written": (streaming_upload.durable_write, "sync_file", _no_room),
    "the disk, for one more name": (vs.part_files, "path_for", _no_room),
    "the free space it keeps": (free_space, "short_of", _down_to_the_floor),
    "the database's own disk": (vs, "_seal_file_checksum", _database_full),
}


@pytest.fixture(params=sorted(FULL))
def full(request, monkeypatch):
    def fill():
        broken = monkeypatch.context()
        broken.__enter__().setattr(*FULL[request.param])
        return broken
    return fill


def test_a_signed_in_finish_is_asked_again_once_there_is_room(signed_in, full):  # noqa: F811
    w = signed_in
    sid = mine._open(w, 1000)
    disk = full()
    with pytest.raises(api.HTTPException) as refused:
        mine._finish(w, sid)
    disk.__exit__(None, None, None)
    assert refused.value.status_code == 507 and "storage" in refused.value.detail
    after = mine._state(w)
    assert (after.sizes, after.blobs, after.sessions) == ([], set(), {sid: "active"}), after
    assert (_staging(w, sid) / "chunk_000000").exists()
    assert mine._finish(w, sid)["size"] == 1000
    done = mine._state(w)
    assert (done.sizes, done.blobs == done.paths, done.sessions) == ([1000], True, {sid: "completed"}), done


def test_an_upload_links_finish_is_asked_again_once_there_is_room(world, full, monkeypatch):  # noqa: F811
    """What it holds on the link stays held meanwhile, and is given back once: by the finish, or by the sweep. The
    sender is told nothing of the disk; the link's owner and the audit log are told why."""
    told = []
    monkeypatch.setattr(api, "_notify_users", lambda who, ntype, *_args, **_how: told.append((who, ntype)))
    link = links._link(world)
    a, b = links._open(world, link, 1000), links._open(world, link, 5000)
    disk = full()
    said = [links._finish(world, link, sid) for sid in (a, b)]
    disk.__exit__(None, None, None)
    assert said == [(507, api._LINK_HAS_NO_ROOM)] * 2 and told == [([link.owner], "receiver_no_room")] * 2, (said, told)
    with world.engine.connect() as c:
        why = c.execute(text("SELECT details->>'reason' FROM audit_logs WHERE action = 'receiver_upload_complete' "
                             "AND resource_id = :i"), {"i": str(link.id)}).scalars().all()
    assert why == ["storage_nearly_full"] * 2
    after = links._state(world, link)
    assert (after.sizes, after.blobs, after.count, after.reserved) == ([], set(), 0, 6000), after
    assert after.sessions == {a: "active", b: "active"} and after.bound == {a, b}
    assert links._finish(world, link, a)[0] == "ok"
    links._sweep(world, link, b)
    done = links._state(world, link)
    assert (done.sizes, done.blobs == done.paths, done.count, done.reserved) == ([1000], True, 1, 0), done
    assert not done.bound and not _staging(world, a).exists() and not _staging(world, b).exists()


def _ends(w, sid):
    with w.engine.connect() as c:
        return c.execute(text("SELECT expires_at FROM chunked_upload_sessions WHERE id = :i"), {"i": sid}).scalar_one()


@pytest.mark.parametrize("way", ["signed in", "a link"])
def test_the_room_is_asked_for_before_the_first_byte_and_puts_off_no_end(
        world, signed_in, monkeypatch, way):  # noqa: F811
    """Each try wrote until the free space was down to what the volume keeps, and only then gave it back; and each one
    put off the end of the upload. Mutations: the room not asked for, or the end put off all the same: caught."""
    w, asked = world, []
    monkeypatch.setattr(api, "_notify_users", lambda *a, **k: None)
    link = links._link(w) if way == "a link" else None
    sid = links._open(w, link, 1000) if link else mine._open(w, 1000)
    before = _ends(w, sid)

    def room_for_nothing_more(additional=0, path=None):
        asked.append((additional, path))
        return free_space.Room(free=1, floor=2, total=3) if additional else None

    def finish():
        if link:
            return links._finish(w, link, sid)[0]
        try:
            return "ok" if mine._finish(w, sid)["size"] == 1000 else None
        except api.HTTPException as refused:
            return refused.status_code
    with monkeypatch.context() as disk:
        disk.setattr(free_space, "short_of", room_for_nothing_more)
        disk.setattr(streaming_upload.StreamingUploadContext, "__enter__", lambda self: pytest.fail("a byte written"))
        assert [finish(), finish()] == [507, 507]
    files = w.storage / str(link.vault if link else w.vault) / "files"          # where a vault on another disk has room
    assert {size for size, _ in asked} == {1000} and files in {path for _, path in asked}, asked
    assert _ends(w, sid) == before
    assert finish() == "ok"


def test_a_link_says_an_upload_stored_meanwhile_has_ended_and_not_that_there_was_no_room(
        world, monkeypatch):  # noqa: F811
    """Two finishes of one upload, and room for one. Mutation: the row not asked: the owner is told that a file could
    not be taken, and it is there: caught."""
    told = []
    monkeypatch.setattr(api, "_notify_users", lambda *a, **k: told.append(a))
    link = links._link(world)
    for error in (lambda: vs._disk_refusal(_down_to_the_floor()), None):
        sid = links._open(world, link, 1000)

        def the_other_was_first(self, *args):
            with world.engine.begin() as c:
                c.execute(text("UPDATE chunked_upload_sessions SET status = 'completed' WHERE id = :i"), {"i": sid})
            if error is None:
                _database_full()
            raise error()
        monkeypatch.setattr(vs.VaultService, "refuse_without_room", the_other_was_first)
        assert links._finish(world, link, sid) == (409, "This upload has already ended.")
    assert not told
    with world.engine.connect() as c:
        assert not c.execute(text("SELECT count(*) FROM audit_logs WHERE resource_id = :i"),
                             {"i": str(link.id)}).scalar_one()
