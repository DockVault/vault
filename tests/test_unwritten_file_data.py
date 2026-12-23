"""What a writer of large files has written and not yet on the disk stays small (app/core/durable_write.py, WriteOut).

Such data is memory of the vault's container that the system cannot take back at once. The deletion of one file of 90
MB, which overwrites it first, got the web server of a vault with 75 MiB free ended by the system every time.

These count, at each write of each writer of whole files, what no write-out has covered yet. The memory it saves shows
only in a container: a reading of its memory.stat makes the system hold the writer up by itself, so a test that watches
that number cannot see the fault.
"""
import errno
import io
import os
import threading
import uuid
from pathlib import Path

import pytest

from _async_run import run_coroutine
from app.core import durable_write, upload_chunk_crypto
from app.core.durable_write import ONE_AT_LEAST, TOGETHER_AT_LEAST, WriteOut
from app.core.security import IdentityChunkCodec
from app.services import encrypted_file_storage, streaming_upload
from app.services.encrypted_file_storage import EncryptedFileStorage
from app.services.streaming_upload import StreamingUploadContext

pytestmark = pytest.mark.unit

MiB = 1024 * 1024
GiB = 1024 * MiB
SIZE = 40 * MiB
ONE_FILE = TOGETHER_AT_LEAST // 2


@pytest.fixture(autouse=True)
def small_vault(monkeypatch):
    """The step of the smallest vault, and nothing left over from another test."""
    monkeypatch.setattr(WriteOut, "_most", TOGETHER_AT_LEAST)
    monkeypatch.setattr(WriteOut, "_together", 0)


@pytest.fixture
def unwritten(monkeypatch):
    """The most of one file that no write-out had covered, read from the file itself: how far it is written, less how
    far it was at its last one."""
    seen = {"most": 0, "outs": 0, "threads": set()}
    on_disk = {}
    lock = threading.Lock()
    due, write_out = WriteOut.due, WriteOut.write_out

    def counted(self, count):
        with lock:
            seen["most"] = max(seen["most"], self._handle.tell() - on_disk.get(id(self), 0))
        return due(self, count)

    def written(self):
        write_out(self)
        with lock:
            on_disk[id(self)] = self._handle.tell()
            seen["outs"] += 1
            seen["threads"].add(threading.current_thread().name)

    monkeypatch.setattr(WriteOut, "due", counted)
    monkeypatch.setattr(WriteOut, "write_out", written)
    return seen


def _held_to_the_step(seen, one_write=MiB):
    assert seen["outs"] >= SIZE // ONE_FILE - 1, "the file was not written out as it was written"
    assert seen["most"] <= ONE_FILE + one_write + 64 * 1024, f"{seen['most'] / MiB:.1f} MiB of it stood unwritten"
    assert WriteOut._together == 0, "a closed file still counts"


def test_an_upload_or_a_copy(tmp_path, unwritten):
    with StreamingUploadContext(uuid.uuid4(), tmp_path / "blob", IdentityChunkCodec()) as ctx:
        for _ in range(SIZE // MiB):
            ctx.write_chunk(b"x" * MiB)
    _held_to_the_step(unwritten)


def test_the_overwriting_of_a_deleted_file(tmp_path, unwritten):
    blob = tmp_path / "blob"
    blob.write_bytes(b"x" * SIZE)
    EncryptedFileStorage(tmp_path).secure_delete(blob)
    assert not blob.exists()
    _held_to_the_step(unwritten)


def test_a_deleted_file_is_overwritten_where_it_lies(tmp_path, monkeypatch):
    """Never empty on the way: an emptied file gives its blocks back, and the random data goes to others."""
    blob = tmp_path / "blob"
    blob.write_bytes(b"secret" * MiB)
    before = blob.stat()
    lengths = []
    wrote = WriteOut.wrote
    monkeypatch.setattr(WriteOut, "wrote", lambda self, n: (lengths.append(os.fstat(self._handle.fileno()).st_size),
                                                            wrote(self, n))[1])
    encrypted_file_storage.overwrite(blob)
    assert lengths and set(lengths) == {before.st_size}, "the file was emptied before it was overwritten"
    assert (blob.stat().st_ino, blob.stat().st_size) == (before.st_ino, before.st_size)
    assert b"secret" not in blob.read_bytes()


@pytest.mark.parametrize("size", [0, 1, MiB - 1, MiB + 1])
def test_files_smaller_than_a_step_go_as_well(tmp_path, size):
    blob = tmp_path / "blob"
    blob.write_bytes(b"x" * size)
    encrypted_file_storage.overwrite(blob)
    assert blob.stat().st_size == size and (size < 100 or blob.read_bytes() != b"x" * size)
    EncryptedFileStorage(tmp_path).secure_delete(blob)
    assert not blob.exists()


@pytest.mark.skipif(os.name == "nt" or getattr(os, "geteuid", lambda: 1)() == 0, reason="root may write any file")
def test_a_file_that_may_not_be_written_is_removed_all_the_same(tmp_path):
    blob = tmp_path / "blob"
    blob.write_bytes(b"x" * 100)
    blob.chmod(0o400)
    EncryptedFileStorage(tmp_path).secure_delete(blob)
    assert not blob.exists()


def test_one_part_that_is_the_whole_file_is_written_out_in_a_thread(tmp_path, unwritten):
    async def sent():
        for _ in range(SIZE // MiB):
            yield b"x" * MiB

    run_coroutine(upload_chunk_crypto.seal_stream_to_file(sent(), tmp_path / "part", SIZE, uuid.uuid4(), 0))
    _held_to_the_step(unwritten)
    assert all(name.startswith("stored-bytes") for name in unwritten["threads"]), (
        "the event loop waited for the disk", unwritten["threads"])


def test_a_buffered_sftp_upload(tmp_path, unwritten):
    paramiko = pytest.importorskip("paramiko")
    from app.sftp import sftp_server
    handle = sftp_server.VaultSFTPHandle(flags=os.O_WRONLY)
    handle.writepath = str(tmp_path / "up")
    handle.writefile = open(handle.writepath, "wb")
    handle._write_out = WriteOut(handle.writefile)
    handle.max_bytes = SIZE
    for at in range(0, SIZE, 32 * 1024):
        assert handle.write(at, b"x" * 32 * 1024) == paramiko.SFTP_OK
    assert unwritten["outs"] >= SIZE // ONE_FILE - 1
    assert unwritten["most"] <= ONE_FILE + 64 * 1024
    handle.finalizer = None
    handle.close()
    assert WriteOut._together == 0, "a closed file still counts"


def test_ten_files_at_once_have_no_ten_times_as_much(tmp_path):
    """Each of ten writers waits before its next write until all have written: together they hold the bound and what
    each may have whatever the others do."""
    most, handles = 0, [open(tmp_path / str(i), "wb") for i in range(10)]
    outs = [WriteOut(handle) for handle in handles]
    try:
        for _ in range(12):
            for handle, out in zip(handles, outs):
                handle.write(b"x" * MiB)
                out.wrote(MiB)
                most = max(most, WriteOut._together)
        assert most <= TOGETHER_AT_LEAST + 10 * ONE_AT_LEAST, f"{most / MiB:.1f} MiB"
    finally:
        for handle, out in zip(handles, outs):
            handle.close()
            out.close()
    assert WriteOut._together == 0


@pytest.mark.parametrize("limit, together", [
    (448 * MiB, 16 * MiB), (GiB, 36 * MiB), (4 * GiB, 146 * MiB), (64 * GiB, 256 * MiB), (None, 256 * MiB)])
def test_a_vault_with_more_memory_waits_for_the_disk_less_often(limit, together):
    assert durable_write.together_for(limit) // MiB == together // MiB


def test_a_disk_error_at_a_write_out_fails_the_upload(tmp_path, monkeypatch):
    """The system reports such an error once. Swallowed here, the last sync would find none and the file's row would be
    written."""
    path = tmp_path / "blob"

    def fails(fd):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(os, "fdatasync", fails, raising=False)
    with pytest.raises(OSError):
        with StreamingUploadContext(uuid.uuid4(), path, IdentityChunkCodec()) as ctx:
            for _ in range(SIZE // MiB):
                ctx.write_chunk(b"x" * MiB)
    assert not Path(path).exists()
    assert WriteOut._together == 0


class _FullDisk(io.FileIO):
    """A file on a disk with room for its first 100 bytes."""

    def write(self, data):
        if self.tell() + len(data) > 100:
            raise OSError(errno.ENOSPC, "No space left on device")
        return super().write(data)


@pytest.mark.parametrize("ends", ["with its last write", "with a write before it", "with the caller's own error"])
def test_an_upload_on_a_full_disk_leaves_no_file_and_counts_for_nothing_more(tmp_path, monkeypatch, ends):
    """The close writes what was left, so a full disk refuses that too: with an error of its own, which skipped the
    removal and the count. The file kept the disk full, and after a few of them every upload waited for the disk at
    each step until the next start. Mutation: the close not in a ``try`` of its own: caught."""
    monkeypatch.setattr(streaming_upload, "open", lambda path, mode: io.BufferedWriter(_FullDisk(path, "w"), 4096),
                        raising=False)
    path = tmp_path / "blob"
    ctx = StreamingUploadContext(uuid.uuid4(), path, IdentityChunkCodec())
    with pytest.raises((OSError, KeyError)) as said:
        with ctx:
            ctx.write_chunk(b"x" * 3000)            # held by the buffer
            if ends == "with a write before it":
                ctx.write_chunk(b"x" * 3000)        # more than it holds: refused here, and again at the close
            if ends == "with the caller's own error":
                raise KeyError("the caller's")
    assert isinstance(said.value, KeyError) == (ends == "with the caller's own error")
    assert not path.exists(), "part of a file nobody has keeps the disk full"
    assert WriteOut._together == 0, "a file that is gone still counts"
    ctx.__exit__(None, None, None)                  # a second one finds nothing to do
