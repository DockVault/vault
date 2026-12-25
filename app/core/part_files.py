"""A stored file has its name only once it is whole.

Every stored file (an upload, a finished upload in pieces, a file sent over SFTP or in a chat, a copy) is written by one
writer, app/services/streaming_upload.py. While it writes, the file is ``{storage}/.writing/<name>.part``. Whole and on
the disk, it is renamed to its place, and only then may a row name it. A server that is ended while it writes (killed,
out of memory, a power cut) removes nothing: what it leaves is a ``.part``, which no row, no legal hold and no backup
of the database can ever name, so it can be removed without asking anybody. One folder holds them all, so finding them
reads one folder and not the whole storage. It is on the storage volume itself: a rename within a volume is one step.

A vault's folder may be on another file system than the storage: a vault moved to another disk by hand, a pool of
disks. Nothing can be renamed from one to the other, so a file of such a folder is written beside its place, as
``<name>.part``. A mark in ``.writing`` (its name says which folder) tells the pruner to look there too. Where the two
look like one file system and the rename is refused all the same, the whole file is copied over that one time, and the
mark has the next ones written there at once.

The pruner removes a ``.part`` nobody has written to for UNTOUCHED (sweep). By its last write, not by its start: a slow
disk or a slow sender may take days, and another web container or the SFTP server may be the one that writes it.

What stays possible: a server ended between the rename and the commit of the row leaves a whole file that no row names.
That one is never looked for. After a database is put back from an older day than the files, every newer file looks the
same, and people want those back.
"""
from __future__ import annotations

import contextlib
import errno
import os
import stat
import time
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Optional

from app.core import durable_write

JOB = "part_files"
FOLDER = ".writing"
SUFFIX = ".part"
# The mark of a folder on another file system: <vault>+files.apart, or <vault>+folders+<folder>.apart. Empty.
APART = ".apart"
# How long nobody has written to a .part before it is removed.
UNTOUCHED = timedelta(hours=24)


def beside(final: Path) -> Path:
    """The name ``final`` has while it is written, in its own folder."""
    return final.with_name(final.name + SUFFIX)


def path_for(root: Path, final: Path) -> Path:
    """The name ``final`` has while it is written, in the storage at ``root``; its folder is made when missing."""
    folder = Path(root) / FOLDER
    durable_write.make_directories(folder)
    if _mark(folder, final).exists():
        return beside(final)
    if os.stat(folder).st_dev != os.stat(final.parent).st_dev:
        _set_mark(folder, final)
        return beside(final)
    return folder / (final.name + SUFFIX)


def _mark(folder: Path, final: Path) -> Path:
    return folder / ("+".join(final.parent.relative_to(folder.parent).parts) + APART)


def _set_mark(folder: Path, final: Path) -> None:
    """On the disk before anything is written beside ``final``: what a stop leaves there is found by it."""
    os.close(os.open(_mark(folder, final), os.O_CREAT | os.O_WRONLY, 0o600))
    durable_write.sync_directory(folder)


def _marked(root: Path, name: str) -> Optional[Path]:
    """The folder a mark of this name is for, None when it is no such name."""
    from app.core.deleted_vault_dirs import canonical_id
    parts = name[:-len(APART)].split("+") if name.endswith(APART) else []
    ids = parts[:1] if parts[1:] == ["files"] else parts[::2] if len(parts) == 3 and parts[1] == "folders" else []
    return root.joinpath(*parts) if ids and all(canonical_id(one) for one in ids) else None


def into_place(part: Path, final: Path) -> None:
    """Give a file that is whole, synced and closed its name, and that name to the disk."""
    try:
        os.replace(part, final)
    except OSError as error:
        if error.errno != errno.EXDEV:
            raise
        _across(part, final)
    durable_write.sync_directory(final.parent)


def _across(part: Path, final: Path) -> None:
    """``into_place`` where no rename leads to ``final``: a copy beside it, whole and on the disk before its name."""
    from app.core import free_space
    _set_mark(part.parent, final)
    if free_space.short_of(part.stat().st_size, final.parent) is not None:
        raise OSError(errno.ENOSPC, "no room for the copy")
    near = beside(final)
    try:
        with open(part, "rb") as there, open(near, "wb") as here:
            out = durable_write.WriteOut(here)
            try:
                while piece := there.read(1024 * 1024):
                    here.write(piece)
                    out.wrote(len(piece))
                durable_write.sync_file(here)
            finally:
                out.close()
        os.replace(near, final)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(near)
        raise
    with contextlib.suppress(OSError):              # it has its name: what stays here is the pruner's
        os.unlink(part)


@dataclass
class Swept:
    files_removed: int = 0
    bytes_reclaimed: int = 0


def sweep(p, *, root: Optional[Path] = None, now: Optional[float] = None) -> Swept:
    """One pass of the pruner's job. ``p`` is the pruner's Pass; ``now``, as time.time(), is the files' own clock."""
    from app.core.deleted_vault_dirs import storage_root
    root = Path(root) if root is not None else storage_root()
    before = (time.time() if now is None else now) - UNTOUCHED.total_seconds()
    done, apart = Swept(), []
    _sweep_folder(p, root / FOLDER, before, done, apart)
    for name in apart:
        folder = _marked(root, name)
        if folder is None or not p.time_left():
            continue
        if not _sweep_folder(p, folder, before, done):      # its vault or folder was deleted
            with contextlib.suppress(OSError):
                os.unlink(root / FOLDER / name)
    if done.files_removed:
        _record(p, done)
    return done


def _sweep_folder(p, folder: Path, before: float, done: Swept, apart: Optional[list] = None) -> bool:
    """Remove what was cut off in one folder, and add the marks there to ``apart``. False when there is no folder."""
    from app.core.deleted_vault_dirs import canonical_id
    try:
        entries = os.scandir(folder)
    except FileNotFoundError:
        return False
    except OSError:                                     # a disk that is away: the next pass
        return True
    with entries:
        for entry in entries:
            if not p.time_left():
                break
            if apart is not None and entry.name.endswith(APART):
                apart.append(entry.name)
            if not entry.name.endswith(SUFFIX) or canonical_id(entry.name[:-len(SUFFIX)]) is None:
                continue
            try:
                found = os.lstat(entry.path)
                if not stat.S_ISREG(found.st_mode) or found.st_mtime >= before:
                    continue
                os.unlink(entry.path)
            except OSError:                             # whole meanwhile, or not to be removed now: the next pass
                continue
            done.files_removed += 1
            done.bytes_reclaimed += found.st_size
    return True


def _record(p, done: Swept) -> None:
    """The pass's retention_pruned row; the files are gone whether or not it is written."""
    from app.services.audit_logger import AuditLogger
    try:
        with p.transaction() as db:
            db.add(AuditLogger(db).build_row(
                action="retention_pruned", status="success", resource_type="file", resource_id=JOB,
                details={"job": JOB, "files_removed": done.files_removed, "bytes_reclaimed": done.bytes_reclaimed}))
    except Exception as exc:  # noqa: BLE001
        from app.core import retention
        retention._say(f"Warning: the record of the {JOB} job's pass was not written ({type(exc).__name__})")
