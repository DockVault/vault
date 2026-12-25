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


# --------------------------------------------------------------------------- a vault on another disk

def _write(root, final, data=b"a" * 1000):
    ctx = StreamingUploadContext(uuid.uuid4(), final, IdentityChunkCodec(),
                                 part_path=part_files.path_for(root, final), full=vs._refuse_when_full)
    with ctx:
        ctx.write_chunk(data)
    return ctx.part_path


@pytest.fixture(params=["files", "folder"])
def elsewhere(request, tmp_path, monkeypatch):
    """A vault whose folder is on another file system: nothing can be renamed into it from the rest of the storage.
    ``seen``: whether the system says so when it is asked (a mount) or only when it is tried (some pools of disks)."""
    vault = str(uuid.uuid4())
    parts = (vault, "files") if request.param == "files" else (vault, "folders", str(uuid.uuid4()))
    folder = tmp_path.joinpath(*parts)
    folder.mkdir(parents=True)
    seen, rename, stat_of, tried = [False], os.replace, os.stat, []

    def replace(source, target):
        if (Path(source).parent == folder) != (Path(target).parent == folder):
            tried.append(1)
            raise OSError(errno.EXDEV, "Invalid cross-device link")
        return rename(source, target)

    def stat(path, *args, **kwargs):
        found = stat_of(path, *args, **kwargs)
        if not seen[0] or path != folder:
            return found
        fields = {name: getattr(found, name) for name in dir(found) if name.startswith("st_")}
        return SimpleNamespace(**{**fields, "st_dev": -1})
    monkeypatch.setattr(part_files.os, "replace", replace)
    monkeypatch.setattr(part_files.os, "stat", stat)
    return SimpleNamespace(folder=folder, root=tmp_path, seen=seen, tried=tried,
                           mark=tmp_path / ".writing" / ("+".join(parts) + ".apart"))


def test_a_vault_on_another_disk_is_written_beside_its_files(elsewhere):
    """The finish of every upload into it failed, and what had been sent was thrown away."""
    elsewhere.seen[0] = True
    final = elsewhere.folder / str(uuid.uuid4())
    assert _write(elsewhere.root, final) == part_files.beside(final) and not elsewhere.tried
    assert _files(elsewhere.root) == {final, elsewhere.mark} and final.read_bytes() == b"a" * 1000


def test_where_only_the_rename_says_so_the_file_is_copied_once(elsewhere):
    first, second = (elsewhere.folder / str(uuid.uuid4()) for _ in range(2))
    assert _write(elsewhere.root, first).parent.name == ".writing"
    assert _files(elsewhere.root) == {first, elsewhere.mark} and first.read_bytes() == b"a" * 1000
    assert _write(elsewhere.root, second) == part_files.beside(second) and len(elsewhere.tried) == 1
    assert _files(elsewhere.root) == {first, second, elsewhere.mark}


@pytest.mark.parametrize("step", ["the free space it keeps", "the disk", "the last sync"])
def test_a_copy_that_fails_leaves_nothing(elsewhere, monkeypatch, step):
    final, sync = elsewhere.folder / str(uuid.uuid4()), durable_write.sync_file

    def near(handle):
        return Path(handle.name).parent == elsewhere.folder
    if step == "the free space it keeps":
        monkeypatch.setattr(free_space, "short_of", lambda size, path: free_space.Room(1, 2, 3))
    else:
        code = errno.ENOSPC if step == "the disk" else errno.EIO
        monkeypatch.setattr(durable_write, "sync_file", lambda handle: _raise(code) if near(handle) else sync(handle))
    with pytest.raises(OSError if step == "the last sync" else vs.StorageLimitExceeded):
        _write(elsewhere.root, final)
    assert _files(elsewhere.root) == {elsewhere.mark}


def _raise(code):
    raise OSError(code, "x")


def test_the_mark_is_on_the_disk_before_anything_is_written_there(elsewhere, monkeypatch):
    """A stop in the middle leaves a .part the pruner finds by it."""
    elsewhere.seen[0], synced = True, []
    monkeypatch.setattr(durable_write, "sync_directory", lambda path: synced.append((path, elsewhere.mark.exists())))
    part_files.path_for(elsewhere.root, elsewhere.folder / str(uuid.uuid4()))
    assert synced[-1] == (elsewhere.mark.parent, True)


def test_the_pruner_looks_there_too_and_in_no_other_folder(elsewhere, swept):
    elsewhere.seen[0] = True
    whole = elsewhere.folder / str(uuid.uuid4())
    _write(elsewhere.root, whole)
    os.utime(whole, (1, 1))
    where = str(elsewhere.folder.relative_to(elsewhere.root))
    old = _left(elsewhere.root, f"{uuid.uuid4()}.part", hours=25, folder=where, size=70)
    stay = [whole, _left(elsewhere.root, f"{uuid.uuid4()}.part", hours=23, folder=where),
            _left(elsewhere.root, f"{uuid.uuid4()}.part", hours=99, folder=f"{uuid.uuid4()}/files")]
    done, _ = swept()
    assert (done.files_removed, done.bytes_reclaimed) == (1, 70)
    assert not old.exists() and all(path.exists() for path in stay) and elsewhere.mark.exists()


def test_the_mark_of_a_deleted_folder_goes_and_a_strange_name_leads_nowhere(tmp_path, swept):
    vault = str(uuid.uuid4())
    gone = _left(tmp_path, f"{vault}+files.apart", hours=0)
    kept = [_left(tmp_path, f"{uuid.uuid4()}.part", hours=99, folder=folder)
            for folder in ("_uploads/x", f"{vault}/other")]
    names = ["..+files.apart", "_uploads+x.apart", f"{vault}+other.apart", f"{vault}+folders+...apart", ".apart",
             f"{vault}+folders+{vault}+files.apart"]
    strange = [_left(tmp_path, name, hours=0) for name in names]
    assert swept()[0].files_removed == 0
    assert not gone.exists() and all(path.exists() for path in kept + strange)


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
