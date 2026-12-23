"""Deleted files whose bytes a stop of the server left on the disk.

A file's deletion commits its row, then overwrites its bytes and removes them. A server that is stopped, ended by the
system or loses power between the two leaves the bytes, and nothing in the database points at them any more. So each
deletion writes a note first, before it commits: a small file in {storage}/.removals with the ids and stored paths of
the files it is about to remove (``write``). The note goes when the bytes are gone (``Note.over``). One that stays is worked off by one of
the pruner's jobs (``sweep``; app/core/retention.py), whose first pass is a minute after the start.

A note proves nothing by itself, since the deletion may have stopped before its commit. The job overwrites and removes
a file only when every one of these holds:

- a note names it, and the deletion that wrote the note is over: it holds a lock (flock) on its note, which the system
  lets go of when the process ends, however it ends. Where there are no such locks, the note is more than GRACE old;
- no files row has its stored path. A stored path is made of a new random id for each file, and never used again;
- the database says that the file was deleted: its trigger records the id of every deleted file in retired_object_ids,
  in the deleting transaction. That no row is there would not be enough: a vault started beside another database, an
  older copy or an empty one, has no row for files that nobody deleted. There the note waits;
- the legal holds let it go: the gate every deletion asks (VaultService._what_no_hold_keeps), and no hold stands on
  the vault when the job asks, whenever it was placed. While one stands, or when it cannot be asked, the note waits;
- the path is a plain file below a vault's own directory, with no link on the way.

A file whose row is there was never deleted, or was moved: it stays, and the note is done with it. So it is with one
that a hold keeps: when the hold is over, its purge writes a note of its own.

A deletion whose note cannot be written (a full disk) goes on without one: it must be possible to delete there above
all. Not on a disk that has become read-only: nothing can be overwritten or removed there, so the deletion is refused
before its commit (ReadOnlyStorageError), and nobody is told that a file is gone whose bytes all stand.

Each pass goes on where the last one ended, so notes that wait never keep the others from their turn.
"""
from __future__ import annotations

import errno
import functools
import json
import os
import stat
import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Iterable, Optional

from app.core import durable_write
from app.core.safe_log import safe_event

try:
    import fcntl
except ImportError:         # Windows: a development checkout and the offline tests
    fcntl = None

DIRECTORY = ".removals"
GRACE = timedelta(hours=1)
# Paths asked about in one statement.
_CHUNK = 500

# The last note this process looked at: the next pass begins after it.
_looked_at = ""


class ReadOnlyStorageError(Exception):
    """The disk with the files is read-only: nothing on it can be deleted."""

    def __init__(self):
        super().__init__("The server's storage is read-only at the moment, so nothing was deleted. "
                         "Tell whoever runs the server.")


class Noting(functools.partial):
    """What a deletion does with its note, as it hands it to whoever carries it out: it waits for the disk, but not
    behind the overwriting of other files."""


class Note:
    """One deletion's note, held by it until it is over, or until its process ends."""

    def __init__(self, path: Path, handle, root: Path, rel_paths):
        self._path, self._handle, self._root = path, handle, root
        self.rel_paths = frozenset(rel_paths)
        self.kept = set()           # those a legal hold keeps, found out after the commit

    def over(self) -> None:
        """The deletion is done. The note goes, unless a file it names is still there and no hold keeps it: moved
        out of the folder meanwhile, or not to be removed. The job finds out which."""
        try:
            if not any(os.path.lexists(self._root / rel) for rel in self.rel_paths - self.kept):
                _remove(self._path)
        finally:
            self._handle.close()


def write(root, files: Iterable[tuple]) -> Optional[Note]:
    """A note that ``files`` (the id and the stored path of each) are about to be removed, on the disk when this
    returns. Before the commit that deletes their rows. None when there is nothing to note, or it cannot be written;
    ReadOnlyStorageError where nothing can be."""
    files = [[str(fid), str(rel)] for fid, rel in files if fid and rel]
    if not files:
        return None
    root = Path(root)
    path = root / DIRECTORY / uuid.uuid4().hex
    handle = None
    try:
        if not path.parent.is_dir():
            durable_write.make_directories(path.parent)
        # Its name says it is a note once it is locked and whole: the job looks at no other.
        handle = open(path.with_suffix(".new"), "x", encoding="utf-8")
        if fcntl is not None:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        json.dump(files, handle)
        durable_write.sync_file(handle)
        os.rename(path.with_suffix(".new"), path)
        durable_write.sync_directory(path.parent)
        return Note(path, handle, root, [rel for _fid, rel in files])
    except OSError as exc:
        safe_event("storage.removal-note.failed", exc)
        if handle is not None:
            handle.close()
            _remove(path.with_suffix(".new"))
            _remove(path)
        if exc.errno == errno.EROFS:
            raise ReadOnlyStorageError() from exc
        return None


def _remove(path: Path) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def _left(path: Path):
    """The note at ``path`` opened (and locked) when the deletion that wrote it is over, else None."""
    try:
        handle = open(path, "r+", encoding="utf-8")      # writable: a lock over NFS asks for it
    except OSError:
        return None
    try:
        if fcntl is not None:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        elif time.time() - os.fstat(handle.fileno()).st_mtime < GRACE.total_seconds():
            raise OSError
        return handle
    except OSError:
        handle.close()
        return None


def _plain_file(root: Path, rel: str) -> bool:
    """Whether ``rel`` is a file itself, below a directory of ``root`` named as a vault, with no link on the way. An
    error of the disk is raised: it does not say that nothing is there."""
    parts = rel.split("/")
    if len(parts) < 2 or any(part in ("", ".", "..") or "\0" in part or "\\" in part for part in parts):
        return False
    if _vault_of(rel) is None:
        return False
    here = root
    try:
        for part in parts[:-1]:
            here = here / part
            if not stat.S_ISDIR(os.lstat(here).st_mode):
                return False
        return stat.S_ISREG(os.lstat(here / parts[-1]).st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False


def _vault_of(rel: str) -> Optional[uuid.UUID]:
    from app.core.deleted_vault_dirs import canonical_id
    return canonical_id(rel.split("/")[0])


def _chunks(items: list):
    return (items[start:start + _CHUNK] for start in range(0, len(items), _CHUNK))


def _to_remove(db, root: Path, files: list) -> tuple:
    """(the stored paths of the noted files to remove, whether the note is worked off with them)."""
    from app.core import kept_tables
    from app.core.deleted_vault_dirs import _gate
    from app.core.models import File, RetiredObjectId
    there = {rel: fid for fid, rel in files if _plain_file(root, rel)}
    settled, deleted = set(), set()
    for paths in _chunks(list(there)):
        settled.update(r[0] for r in db.query(File.storage_path).filter(File.storage_path.in_(paths)).all())
        settled.update(r[2] for r in kept_tables.kept_rows(db, paths))
        deleted.update(r[0] for r in db.query(RetiredObjectId.id).filter(
            RetiredObjectId.id.in_([there[rel] for rel in paths]),
            RetiredObjectId.kind == RetiredObjectId.KIND_FILE).all())
    rest = [rel for rel in there if rel not in settled]
    held = {vid for vid in {_vault_of(rel) for rel in rest} if kept_tables.vault_keeps(db, vid)}
    free = [rel for rel in rest if there[rel] in deleted and _vault_of(rel) not in held]
    gone, _kept, _paths = _gate(db)._what_no_hold_keeps(free)
    return gone, len(gone) == len(rest)


def sweep(p, *, root=None) -> int:
    """One pass of the job (see the module's text): how many files it removed. ``p`` is the pruner's Pass."""
    global _looked_at
    from app.core import retention
    from app.core.deleted_vault_dirs import _gate, storage_root
    root = Path(root) if root is not None else storage_root()
    try:
        names = sorted(os.listdir(root / DIRECTORY))
    except OSError:
        return 0
    names = [name for name in names if name > _looked_at] + [name for name in names if name <= _looked_at]
    removed = 0
    for name in names:
        if not p.time_left():
            break
        before, _looked_at = _looked_at, name
        path = root / DIRECTORY / name
        note = _left(path)
        if note is None:
            continue
        try:
            if name.endswith(".new"):       # never finished, so nothing was deleted after it
                _remove(path)
                continue
            try:
                files = [(uuid.UUID(fid), str(rel)) for fid, rel in json.load(note)]
            except (ValueError, TypeError, AttributeError) as exc:
                # Damaged on the disk: it was whole when it got its name. Nothing can be read out of it later either.
                safe_event("storage.removal-note.unreadable", exc)
                _remove(path)
                continue
            try:
                with p.transaction() as db:
                    gone, all_of_it = _to_remove(db, root, files)
                    service = _gate(db)
            except OSError as exc:              # the disk did not answer: the note waits
                safe_event("storage.removal-note.waits", exc)
                continue
            for rel in gone:
                if not p.time_left():
                    all_of_it, _looked_at = False, before       # the next pass goes on with this one
                    break
                service._destroy([rel], fallback=True)
                if os.path.lexists(root / rel):
                    all_of_it = False
                else:
                    removed += 1
            if all_of_it:
                _remove(path)
        finally:
            note.close()
    if removed:
        retention._say(f"The pruner removed {removed} deleted files whose bytes a stop of the server had left")
    return removed
