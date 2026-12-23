"""Stored bytes reach the disk before anything says they exist.

A file's bytes and the row that lists it are written by two systems with two ideas of "written". The
database forces each commit to the disk before it answers. A file that is only closed sits in the
kernel's page cache, which writes it out some seconds later. A host that loses power in between comes
back with the row and without the bytes: the file is listed, and its download fails. So every writer of
stored bytes calls these before a row, or an answer to the client, says the bytes are there:

- :func:`sync_file` on the open file, after its last write and before it is closed, or renamed into
  place: the file's content and size are on the disk;
- :func:`sync_directory` on the directory the file was created or renamed into: its name is on the disk;
- :func:`make_directories` for a directory the file needs: each directory it creates is synced into its
  parent, so the path down to the file is on the disk too.

A large file is also written out as it is written, a few MiB at a time (:class:`WriteOut`), in the thread that writes
it. What is written and not yet on the disk stays in memory and counts against the container's limit, and the system
cannot take it back at once as it takes back what it has only read. It is meant to hold a writer up before that is too
much, but looks at numbers that may be seconds old: a file of 90 MB is overwritten sooner (each stored file is, before
it is deleted). A vault with 75 MiB free had its web server ended by the system at every such deletion.

None of them is called on an error path that removes the file. There is nothing there to keep.

What this cannot do: survive a disk that reports a write it has not made. And it changes nothing for a
process that is killed: its writes are already in the kernel, which keeps them. Only a power cut or a
kernel crash loses what was never synced.
"""
from __future__ import annotations

import errno
import os
import threading
from pathlib import Path
from typing import Optional

from app.core import memory_limit

# Windows cannot open a directory to sync it. The vault runs on Linux; this lets a development
# checkout and the offline tests run on Windows, where only the directory step is skipped.
DIRECTORY_SYNC = os.name != "nt"

# What a filesystem that cannot sync a directory at all answers. PostgreSQL ignores these two for a
# directory for the same reason. Every other error, EIO above all, means the name may not be on the
# disk, and is raised.
_CANNOT_SYNC_DIRECTORY = frozenset({errno.EINVAL, errno.EBADF})

# A directory this process may create entries in but not read (write and search permission, no read)
# cannot be opened, so it cannot be synced from here; PostgreSQL skips it too. That is a parent the
# vault does not own, as the one a custom storage path is first created in can be: an upload or a
# start there must not fail for a sync it cannot do, as neither did before directories were synced.
_CANNOT_OPEN_DIRECTORY = frozenset({errno.EACCES})


def sync_file(handle) -> None:
    """Force a file's content to the disk: an open file object (its buffer is flushed first) or a
    descriptor from ``os.open``."""
    if isinstance(handle, int):
        os.fsync(handle)
        return
    handle.flush()
    os.fsync(handle.fileno())


# The most all files of this process have written and not on the disk, together: this part of the memory the vault may
# use, between the two bounds. 16 MiB in 448, 146 in 4 GiB: each write-out waits for the disk, and a vault with memory
# to spare need not wait often. One file has half of it at most; each goes on to ONE_AT_LEAST whatever the others have.
PART_OF_THE_MEMORY = 28
TOGETHER_AT_LEAST = 16 * 1024 * 1024
TOGETHER_AT_MOST = 256 * 1024 * 1024
ONE_AT_LEAST = 1024 * 1024


def together_for(limit: Optional[int]) -> int:
    """How much all files may have unwritten in a vault that may use ``limit`` bytes (None: not known, the most)."""
    if limit is None:
        return TOGETHER_AT_MOST
    return max(TOGETHER_AT_LEAST, min(TOGETHER_AT_MOST, limit // PART_OF_THE_MEMORY))


class WriteOut:
    """Keeps what one open file has written, but not yet on the disk, small. The writer says each write (``wrote``),
    and in between the file is written out in its thread, which waits for the disk; so never on the event loop:
    ``due`` counts and answers whether to call ``write_out``, which such a writer hands to a thread.

    It says nothing about the file being whole: ``sync_file`` still follows the last write. An error of the disk is
    raised here, as the system reports it once only and the last sync would then find none. ``close`` when the file is
    closed, whatever became of it: what it had written no longer counts."""

    _lock = threading.Lock()
    _together = 0
    _most: Optional[int] = None             # together_for(what this vault may use), read once, at the first file

    def __init__(self, handle):
        self._handle = handle
        self.unwritten = 0
        if WriteOut._most is None:
            WriteOut._most = together_for(memory_limit.for_the_vault().limit)

    @staticmethod
    def at_most() -> int:
        """How much one file writes before it is written out."""
        return WriteOut._most // 2

    def due(self, count: int) -> bool:
        with WriteOut._lock:
            self.unwritten += count
            WriteOut._together += count
            return self.unwritten >= self.at_most() or (WriteOut._together >= WriteOut._most
                                                        and self.unwritten >= ONE_AT_LEAST)

    def write_out(self) -> None:
        self._handle.flush()
        fd = self._handle.fileno()
        getattr(os, "fdatasync", os.fsync)(fd)
        self.close()
        # On the disk, it is only a copy in memory: given back, so that a large file does not take the place of what
        # the vault reads again and again.
        if hasattr(os, "posix_fadvise"):
            try:
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            except OSError:
                pass

    def wrote(self, count: int) -> None:
        if self.due(count):
            self.write_out()

    def close(self) -> None:
        with WriteOut._lock:
            WriteOut._together -= self.unwritten
            self.unwritten = 0


def sync_directory(path) -> None:
    """Force the names in directory ``path`` to the disk: a file just created in it or renamed into
    it is then found there after a power cut."""
    if not DIRECTORY_SYNC:
        return
    try:
        fd = os.open(os.fspath(path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError as exc:
        if exc.errno in _CANNOT_OPEN_DIRECTORY:
            return
        raise
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _CANNOT_SYNC_DIRECTORY:
            raise
    finally:
        os.close(fd)


def make_directories(path) -> None:
    """Create ``path`` and any missing directory above it, like ``mkdir -p``, syncing each directory
    it creates into its parent, from the top down.

    A directory another process creates in the same moment is synced as well, since this one cannot
    know whether its creator got that far. A directory that was already there is left as it is.
    """
    path = Path(path)
    missing = []
    current = path
    while not current.is_dir():
        missing.append(current)
        if current.parent == current:
            break
        current = current.parent
    for directory in reversed(missing):
        try:
            directory.mkdir()
        except FileExistsError:
            if not directory.is_dir():
                raise
        sync_directory(directory.parent)
