"""
Encrypted File Storage — secure-deletion helper.

The whole-file AES-256-GCM writer that used to live here has been removed. Every
upload now goes through the AES-GCM chunked at-rest stream (see
``VaultService.upload_file_streaming``), which binds each chunk's AAD to
``vault_id`` + ``file_id``. Only the secure-delete overwrite helper below is used
by the live code (``VaultService`` calls it when destroying a blob).
"""

import contextlib
import os
from pathlib import Path
import secrets
import threading

from app.core import durable_write
from app.core.safe_log import safe_event


_AT_ONCE = 1024 * 1024


def overwrite(path) -> None:
    """The stored file ``path`` filled with random data, on the disk when this returns: what comes before its removal.

    In place: opened without emptying it. Emptied first, as it was until 0.40, the file gives its blocks back to the
    file system, and the random data is written to whichever it gets next, while the old bytes stay where they were.
    So it needs no room on a full disk either. Where the storage itself writes elsewhere (a solid-state disk, a file
    system that copies on writing, a snapshot), old bytes can remain all the same (docs/guides/hardening.md).

    In steps, each on the disk before the next, and one step at a time in the whole container (_a_step): what waits for
    the disk is one step, however many files go at once."""
    with open(path, 'r+b') as f:
        remaining = os.fstat(f.fileno()).st_size
        out = durable_write.WriteOut(f)
        try:
            while remaining > 0:
                with _a_step():
                    step = min(out.at_most(), remaining)
                    remaining -= step
                    while step > 0:
                        chunk = secrets.token_bytes(min(_AT_ONCE, step))
                        f.write(chunk)
                        out.wrote(len(chunk))
                        step -= len(chunk)
                    if remaining == 0:
                        durable_write.sync_file(f)
                    elif out.unwritten:
                        out.write_out()
        finally:
            out.close()


_step = threading.Lock()


@contextlib.contextmanager
def _a_step():
    """The turn to overwrite one step, one in the container: the web server, its SFTP server and the administration's
    process share the memory and the disk. By two lock files (flock), beside those of the password hashes: who has had
    the turn stands behind whoever waits already before it has the next one, so a small file goes in between the steps
    of a large one. The system lets go of them if the process ends. Where they cannot be used, one at a time in this
    process: the file is overwritten all the same."""
    held = _locked()
    if held is None:
        with _step:
            yield
        return
    try:
        yield
    finally:
        os.close(held)          # and with it the lock


def _locked():
    """The open file whose lock is the turn, once it is this thread's; None where it cannot be had."""
    from app.core import hash_slots
    directory = hash_slots._shared_directory()
    if directory is None:
        return None
    import fcntl
    flags, held, in_line = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, None, None
    try:
        held = os.open(os.path.join(directory, "overwriting"), flags, 0o600)
        in_line = os.open(os.path.join(directory, "overwriting-next"), flags, 0o600)
        fcntl.flock(in_line, fcntl.LOCK_EX)
        fcntl.flock(held, fcntl.LOCK_EX)
        return held
    except OSError:
        if held is not None:
            os.close(held)
        return None
    finally:
        if in_line is not None:
            os.close(in_line)


class EncryptedFileStorage:
    """Filesystem helper for securely destroying stored vault blobs."""

    def __init__(self, base_storage_path: Path):
        """
        Args:
            base_storage_path: Base directory for file storage; made, if it is not there, as every
                directory stored files live in is, synced into its parent (see durable_write)
        """
        self.storage_path = Path(base_storage_path)
        durable_write.make_directories(self.storage_path)

    def secure_delete(self, storage_path: Path) -> None:
        """
        Securely delete a stored file by overwriting it with random data before
        removal (single pass), for compliance with data-protection regulations.

        Args:
            storage_path: Path to file to delete
        """
        if not storage_path.exists():
            return

        try:
            overwrite(storage_path)

            # Finally, delete the file
            storage_path.unlink()

        except Exception as e:
            # If secure deletion fails, still try to delete normally. Log only the event + exception
            # class -- an OSError here carries the file's on-disk PATH, which must not reach the log.
            safe_event("storage.secure-delete.failed", e)
            try:
                storage_path.unlink()
            except Exception:
                pass
