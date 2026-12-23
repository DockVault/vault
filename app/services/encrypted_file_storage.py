"""
Encrypted File Storage — secure-deletion helper.

The whole-file AES-256-GCM writer that used to live here has been removed. Every
upload now goes through the AES-GCM chunked at-rest stream (see
``VaultService.upload_file_streaming``), which binds each chunk's AAD to
``vault_id`` + ``file_id``. Only the secure-delete overwrite helper below is used
by the live code (``VaultService`` calls it when destroying a blob).
"""

import os
from pathlib import Path
import secrets
from app.core import durable_write
from app.core.safe_log import safe_event


_AT_ONCE = 1024 * 1024


def overwrite(path) -> None:
    """The stored file ``path`` filled with random data, on the disk when this returns: what comes before its removal.

    In place: opened without emptying it. Emptied first, as it was until 0.40, the file gives its blocks back to the
    file system, and the random data is written to whichever it gets next, while the old bytes stay where they were.
    So it needs no room on a full disk either. Where the storage itself writes elsewhere (a solid-state disk, a file
    system that copies on writing, a snapshot), old bytes can remain all the same (docs/guides/hardening.md)."""
    with open(path, 'r+b') as f:
        remaining = os.fstat(f.fileno()).st_size
        out = durable_write.WriteOut(f)
        try:
            while remaining > 0:
                chunk = secrets.token_bytes(min(_AT_ONCE, remaining))
                f.write(chunk)
                out.wrote(len(chunk))
                remaining -= len(chunk)
        finally:
            out.close()
        durable_write.sync_file(f)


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
