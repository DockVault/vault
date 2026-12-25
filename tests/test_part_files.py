"""A stored file has its name only once it is whole (app/core/part_files.py), and the pruner removes what a stop of the
server left of one. A server that is killed runs no error path, so it is played by a writer nobody ever closes."""
import ast
import errno
import os
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import durable_write, free_space, part_files, retention  # noqa: E402
from app.core.security import IdentityChunkCodec  # noqa: E402
from app.services import vault_service as vs  # noqa: E402
from app.services.streaming_upload import StreamingUploadContext  # noqa: E402

pytestmark = pytest.mark.unit
HOUR = 3600
APP = Path(__file__).resolve().parents[1] / "app"


@pytest.fixture
def writer(tmp_path):
    """A stored file's writer as upload_file_streaming makes one, in a storage of its own."""
    final = tmp_path / str(uuid.uuid4()) / "files" / str(uuid.uuid4())
    final.parent.mkdir(parents=True)
    ctx = StreamingUploadContext(uuid.uuid4(), final, IdentityChunkCodec(),
                                 part_path=part_files.path_for(tmp_path, final), full=vs._refuse_when_full)
    yield SimpleNamespace(ctx=ctx, final=final, part=ctx.part_path, root=tmp_path)
    if ctx.file_handle:
        ctx.file_handle.close()


def _files(root):
    return {p for p in root.rglob("*") if p.is_file()}


def test_the_file_has_its_name_only_once_it_is_whole(writer):
    with writer.ctx as ctx:
        ctx.write_chunk(b"a" * 1000)
        ctx.sync_written()
        assert _files(writer.root) == {writer.part}, "a file cut off here would look like a stored one"
    assert _files(writer.root) == {writer.final} and writer.final.read_bytes() == b"a" * 1000
    assert writer.part.parent == writer.root / ".writing" and writer.part.name == writer.final.name + ".part"


def test_it_is_on_the_disk_before_it_gets_its_name_and_the_name_after(writer, monkeypatch):
    done = []
    for name in ("sync_file", "sync_directory"):
        monkeypatch.setattr(durable_write, name, lambda what, name=name: done.append((name, writer.final.exists())))
    with writer.ctx as ctx:
        ctx.write_chunk(b"a")
    assert done == [("sync_file", False), ("sync_directory", True)]


def _broken(*args):
    raise OSError(errno.EIO, "Input/output error")


@pytest.mark.parametrize("step", ["sync_file", "sync_directory"])
def test_a_file_that_could_not_be_put_on_the_disk_leaves_nothing_under_either_name(writer, monkeypatch, step):
    monkeypatch.setattr(durable_write, step, _broken)
    with pytest.raises(OSError):
        with writer.ctx as ctx:
            ctx.write_chunk(b"a")
    assert not _files(writer.root)


def test_a_refused_file_leaves_nothing(writer):
    with pytest.raises(RuntimeError):
        with writer.ctx as ctx:
            ctx.write_chunk(b"a")
            raise RuntimeError("refused")
    assert not _files(writer.root)


def test_one_writer_writes_every_stored_file():
    """Every way in (uploads, finishes, SFTP, chats, copies) asks upload_file_streaming for its writer: the only place
    that makes one, and it writes under the other name."""
    made = []
    for path in APP.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "StreamingUploadContext(" in text:
            made += [(path.name, {k.arg for k in node.keywords}) for node in ast.walk(ast.parse(text))
                     if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "StreamingUploadContext"]
    assert len(made) == 1 and made[0][0] == "vault_service.py" and {"part_path", "full"} <= made[0][1], made


# --------------------------------------------------------------------------- a full disk

def _no_room(*args, **kwargs):
    raise OSError(errno.ENOSPC, "No space left on device")


class _FullHandle:
    """An open file on a disk with no room: each write is refused."""

    def __init__(self, handle):
        self._handle = handle
        self.write = _no_room

    def __getattr__(self, name):
        return getattr(self._handle, name)


@pytest.mark.parametrize("where", ["opening it", "a write", "the last sync", "a sync before the end"])
def test_a_full_disk_is_said_as_that_and_leaves_nothing(writer, monkeypatch, where):
    """It was an error of the vault's own, and a finish then threw away what had been sent."""
    with pytest.raises(vs.StorageLimitExceeded) as refused:
        if where == "opening it":
            monkeypatch.setattr("app.services.streaming_upload.open", _no_room, raising=False)
        with writer.ctx as ctx:
            if where == "a write":
                ctx.file_handle = _FullHandle(ctx.file_handle)
            else:
                monkeypatch.setattr(durable_write, "sync_file", _no_room)
            ctx.write_chunk(b"a")
            if where == "a sync before the end":
                ctx.sync_written()
    assert (refused.value.kind, str(refused.value)) == ("disk", free_space.FULL_TEXT)
    assert not _files(writer.root)


@pytest.mark.parametrize("error, full", [
    (OSError(errno.ENOSPC, "x"), True), (OSError(getattr(errno, "EDQUOT", errno.ENOSPC), "x"), True),
    (OSError(errno.EIO, "x"), False), (ValueError("x"), False),
    (SimpleNamespace(orig=SimpleNamespace(pgcode="53100")), True),
    (SimpleNamespace(orig=SimpleNamespace(pgcode="55P03")), False)])
def test_what_a_full_disk_is(error, full):
    assert free_space.is_full(error) is full


# --------------------------------------------------------------------------- the pruner

class _Pass:
    def __init__(self, times=10 ** 6):
        self.times, self.rows = times, []

    def time_left(self):
        self.times -= 1
        return self.times >= 0


@pytest.fixture
def swept(tmp_path, monkeypatch):
    monkeypatch.setattr(part_files, "_record", lambda p, done: p.rows.append(done))

    def go(p=None):
        p = p or _Pass()
        return part_files.sweep(p, root=tmp_path), p
    return go


def _left(root, name, *, hours, size=10, folder=".writing"):
    path = root / folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    at = time.time() - hours * HOUR
    os.utime(path, (at, at))
    return path


def test_only_a_part_nobody_wrote_to_for_a_day_goes(tmp_path, swept):
    old = _left(tmp_path, f"{uuid.uuid4()}.part", hours=24.1, size=700)
    vault = str(uuid.uuid4())
    stay = [_left(tmp_path, f"{uuid.uuid4()}.part", hours=23.9),
            _left(tmp_path, f"{uuid.uuid4()}.part", hours=-5),                      # a clock that was put back
            _left(tmp_path, str(uuid.uuid4()), hours=900),                          # not a .part
            _left(tmp_path, "notes.part", hours=900),
            _left(tmp_path, f"{str(uuid.uuid4()).upper()}.part", hours=900),
            _left(tmp_path, str(uuid.uuid4()), hours=900, folder=f"{vault}/files"),       # whole, whatever its row says
            _left(tmp_path, f"{uuid.uuid4()}.part", hours=900, folder=f"{vault}/files"),
            _left(tmp_path, "chunk_000000", hours=900, folder="_uploads/x")]
    done, p = swept()
    assert not old.exists() and all(path.exists() for path in stay)
    assert (done.files_removed, done.bytes_reclaimed) == (1, 700) and p.rows == [done]
    assert swept()[0].files_removed == 0


def test_a_folder_named_as_one_and_a_link_stay(tmp_path, swept):
    folder = tmp_path / ".writing" / f"{uuid.uuid4()}.part"
    folder.mkdir(parents=True)
    kept = _left(tmp_path, "kept", hours=900, folder="else")
    link = tmp_path / ".writing" / f"{uuid.uuid4()}.part"
    try:
        os.symlink(kept, link)
        os.utime(link, (1, 1), follow_symlinks=False)
    except (OSError, NotImplementedError):
        link = None                                                                 # Windows without the right
    os.utime(folder, (1, 1))
    assert swept()[0].files_removed == 0 and folder.exists() and kept.exists() and (link is None or link.is_symlink())


def test_a_write_long_after_the_start_keeps_it(writer, swept):
    """A finish of days on a slow disk: judged by its last write, though it began long before."""
    with writer.ctx as ctx:
        ctx.write_chunk(b"a")
        ctx.sync_written()
        os.utime(writer.part, (1, 1))
        ctx.write_chunk(b"b")
        ctx.sync_written()
        assert swept()[0].files_removed == 0
    assert writer.final.read_bytes() == b"ab"


def test_a_storage_nothing_was_written_to_and_a_pass_out_of_time(tmp_path, swept):
    assert swept()[0].files_removed == 0
    for _ in range(3):
        _left(tmp_path, f"{uuid.uuid4()}.part", hours=30)
    assert swept(_Pass(times=2))[0].files_removed == 2 and swept()[0].files_removed == 1


def test_the_pruner_has_the_job(monkeypatch):
    job = next(job for job in retention.JOBS if job.name == "part_files")
    monkeypatch.setattr(part_files, "sweep", lambda p: part_files.Swept(files_removed=3))
    assert job.run(None).deleted == 3 and job.held is False


def test_the_jobs_record_has_no_name(monkeypatch):
    added = []

    class _Transaction:
        def __enter__(self):
            return SimpleNamespace(add=added.append)

        def __exit__(self, *a):
            return False
    monkeypatch.setattr("app.services.audit_logger.AuditLogger",
                        lambda db: SimpleNamespace(build_row=lambda **row: row))
    part_files._record(SimpleNamespace(transaction=_Transaction), part_files.Swept(2, 900))
    assert [(row["action"], row["details"]) for row in added] == [
        ("retention_pruned", {"job": "part_files", "files_removed": 2, "bytes_reclaimed": 900})]
