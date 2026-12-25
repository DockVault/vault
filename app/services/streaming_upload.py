"""
Streaming upload context for handling chunked file uploads.
"""
import hashlib
from pathlib import Path
from typing import Optional

from app.core import durable_write, part_files


class ChunkTooLarge(Exception):
    """A request body ran past the budget it was allowed."""


class EmptyBody(Exception):
    """A request body carried no bytes at all."""


async def receive_bounded(stream, dest_path: Path, limit: int):
    """Write an incoming body to `dest_path` as it arrives, refusing to exceed `limit`.

    Returns ``(bytes_written, sha256_hex)``. The digest is accumulated in passing, because the
    only other way to get it is to keep the body -- which is the thing this exists to avoid.

    The whole point is that nothing larger than one piece of the stream is ever held. An earlier
    version of the chunk handler accumulated the body in a bytearray and then copied it, bounded by
    how much of the *file* was still outstanding rather than by any per-request size. That bound is
    right for the session's transient disk and useless for memory: a client that declared its file
    as a single chunk was permitted to hold all of it, twice. Measured at 128 MB, that was 273.7 MB
    against 22.7 MB for the same file in 5 MB pieces -- the client chose the server's memory.

    `dest_path` must be unique to this call. The file is now held open for the whole transfer
    rather than for the length of one write, so a path shared with a concurrent caller is a path
    two writers interleave into, and the cleanup below would delete the other one's work.

    Both refusals -- over the limit, and nothing at all -- raise rather than returning, so that the
    partial file is removed on one path instead of being the caller's job to remember. They are
    plain exceptions rather than HTTP errors so this stays importable and testable without the API
    stack; the caller maps them to statuses.
    """
    digest = hashlib.sha256()
    written = 0
    try:
        with open(dest_path, 'wb') as handle:
            async for piece in stream:
                written += len(piece)
                if written > limit:
                    raise ChunkTooLarge(limit)
                digest.update(piece)
                handle.write(piece)
            if not written:
                raise EmptyBody()
            # On the disk before the caller can count it as received.
            durable_write.sync_file(handle)
    except BaseException:
        # Within a live session nothing reclaims an individual temp file -- the periodic sweeper
        # and the completion paths remove the session directory wholesale, which is too late to
        # help a session that is still uploading.
        try:
            dest_path.unlink()
        except OSError:
            pass
        raise
    return written, digest.hexdigest()


class StreamingUploadContext:
    """
    Context manager for streaming file uploads with chunked encryption.

    The `codec` plugs in the at-rest format. It must expose:
      - ``header() -> bytes``: written once when the file is opened (may be empty).
      - ``encrypt(chunk: bytes, index: int) -> bytes``: the on-disk bytes for one
        chunk; ``index`` is the monotonic 0-based position (used by the AES-GCM codec
        as part of each chunk's AAD, so reorders are detectable on read).
    See ``security.GcmChunkStreamCodec`` (Standard vaults) and
    ``security.IdentityChunkCodec`` (zero-knowledge passthrough).
    """

    def __init__(self, file_id, storage_path: Path, codec, guard=None, part_path: Optional[Path] = None, full=None):
        self.file_id = file_id
        self.storage_path = storage_path
        # Where the file is while it is written (app/core/part_files.py): it gets its name once it is whole.
        self.part_path = part_path or part_files.beside(storage_path)
        # Told of an error of the disk (app/core/free_space.py, is_full): raises the refusal of a file the volume has
        # no room for, and returns for any other error.
        self.full = full
        self.codec = codec
        # Asked before each chunk is written (app/core/free_space.py, WriteGuard): raises to stop the transfer
        # when the storage volume is down to the free space it keeps. The error removes the file (__exit__).
        self.guard = guard
        self.file_handle = None
        self.write_out = None
        self.total_bytes = 0
        self.hasher = hashlib.sha256()
        self.chunks_written = 0

    def __enter__(self):
        """Open file for writing encrypted chunks and emit the format header."""
        try:
            self.file_handle = open(self.part_path, 'wb')
        except OSError as error:            # a volume with no room for one more name
            self._say_if_full(error)
            raise
        self.write_out = durable_write.WriteOut(self.file_handle)
        header = self.codec.header()
        if header:
            self.file_handle.write(header)
        return self

    def _say_if_full(self, error) -> None:
        if self.full is not None:
            self.full(error)

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Close the stream -- writing its terminal first, if the format has one -- and, on a clean
        exit, leave the file on the disk before returning.

        The terminal only on a clean exit. A failed upload must NOT be terminated: a terminal says
        "this file is complete", and writing one over a partial upload would turn a detectable
        truncation into an object that authenticates as whole. On the error path the file is removed
        below anyway, but the ordering matters more than the cleanup does, because the cleanup is
        best-effort.

        Every caller commits the file's row after this returns, and the database forces that commit
        to the disk. So the file goes first: its content, synced before the close, and then its name,
        which it gets only here (app/core/part_files.py), synced after it. A step that fails fails the
        upload as a failed terminal write does: the file is removed and the error raised, so no row is
        written for it. Nothing is synced on the error path, where the file is removed.
        """
        failed = None
        # Taken once, so a second exit (an SFTP discard after a failed clean exit) finds nothing to
        # close and only the removal below, which is then a no-op.
        handle, self.file_handle = self.file_handle, None
        if handle:
            try:
                if exc_type is None:
                    if hasattr(self.codec, 'terminal'):
                        handle.write(self.codec.terminal())
                    durable_write.sync_file(handle)
            except Exception as e:      # noqa: BLE001 - out of disk, I/O error
                # Must not escape before the close below, or the handle leaks and the cleanup
                # never runs -- `exc_type` is still None on this path, so the error branch would
                # not fire either. The partial blob is unreadable regardless (no terminal), but
                # leaking a descriptor and a file is not a good way to express that.
                failed = e
            finally:
                try:
                    handle.close()
                except Exception as e:      # noqa: BLE001 - closing writes what was left, and a full disk refuses it
                    failed = failed or e    # the file is closed all the same
                finally:
                    self.write_out.close()
            if exc_type is None and failed is None:
                try:
                    part_files.into_place(self.part_path, self.storage_path)
                except Exception as e:  # noqa: BLE001 - the file's name may not be on the disk
                    failed = e

        # If there was an error, clean up the file, under whichever name it has by now
        if exc_type is not None or failed is not None:
            for path in (self.part_path, self.storage_path):
                try:
                    path.unlink()
                except OSError:
                    pass

        # An error the caller brings goes on as it is: what the close said after it adds nothing.
        if failed is not None and exc_type is None:
            self._say_if_full(failed)
            raise failed
        return False

    def sync_written(self) -> None:
        """Force what has been written so far to the disk, and keep the file open.

        For a caller that finishes the upload under a lock: the clean exit syncs again, and then only
        what was written since is left to go to the disk, so the lock is not held while a large file
        is written out."""
        try:
            durable_write.sync_file(self.file_handle)
        except OSError as error:
            self._say_if_full(error)
            raise

    def write_chunk(self, chunk: bytes) -> int:
        """
        Write and encrypt a chunk of data.

        Args:
            chunk: Raw chunk data

        Returns:
            Number of bytes written (raw, before encryption)
        """
        if not chunk:
            return 0

        if self.guard is not None:
            self.guard.wrote(len(chunk))

        # Update checksum with raw data
        self.hasher.update(chunk)

        # Encrypt chunk (bound to its 0-based position for the AEAD AAD)
        encrypted_chunk = self.codec.encrypt(chunk, self.chunks_written)

        # Write to file
        try:
            self.file_handle.write(encrypted_chunk)
            self.write_out.wrote(len(encrypted_chunk))
        except OSError as error:
            self._say_if_full(error)
            raise

        # Update counters
        chunk_size = len(chunk)
        self.total_bytes += chunk_size
        self.chunks_written += 1

        return chunk_size
    
    def get_checksum(self) -> str:
        """Get SHA256 checksum of original (unencrypted) data."""
        return self.hasher.hexdigest()
    
    def get_total_size(self) -> int:
        """Get total bytes written (original size, not encrypted size)."""
        return self.total_bytes
