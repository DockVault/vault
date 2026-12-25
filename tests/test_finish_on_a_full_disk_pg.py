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
