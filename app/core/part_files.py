"""A stored file has its name only once it is whole.

Every stored file (an upload, a finished upload in pieces, a file sent over SFTP or in a chat, a copy) is written by one
writer, app/services/streaming_upload.py. While it writes, the file is ``{storage}/.writing/<name>.part``. Whole and on
the disk, it is renamed to its place, and only then may a row name it. A server that is ended while it writes (killed,
out of memory, a power cut) removes nothing: what it leaves is a ``.part``, which no row, no legal hold and no backup
of the database can ever name, so it can be removed without asking anybody. One folder holds them all, so finding them
reads one folder and not the whole storage. It is on the storage volume itself: a rename within a volume is one step.

The pruner removes a ``.part`` nobody has written to for UNTOUCHED (sweep). By its last write, not by its start: a slow
disk or a slow sender may take days, and another web container or the SFTP server may be the one that writes it.

What stays possible: a server ended between the rename and the commit of the row leaves a whole file that no row names.
That one is never looked for. After a database is put back from an older day than the files, every newer file looks the
same, and people want those back.
"""
from __future__ import annotations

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
# How long nobody has written to a .part before it is removed.
UNTOUCHED = timedelta(hours=24)


def beside(final: Path) -> Path:
    """The name ``final`` has while it is written, in its own folder."""
    return final.with_name(final.name + SUFFIX)


def path_for(root: Path, final: Path) -> Path:
    """The name ``final`` has while it is written, in the storage at ``root``; its folder is made when missing."""
    folder = Path(root) / FOLDER
    durable_write.make_directories(folder)
    return folder / (final.name + SUFFIX)


def into_place(part: Path, final: Path) -> None:
    """Give a file that is whole, synced and closed its name, and that name to the disk."""
    os.replace(part, final)
    durable_write.sync_directory(final.parent)


@dataclass
class Swept:
    files_removed: int = 0
    bytes_reclaimed: int = 0


def sweep(p, *, root: Optional[Path] = None, now: Optional[float] = None) -> Swept:
    """One pass of the pruner's job. ``p`` is the pruner's Pass; ``now``, as time.time(), is the files' own clock."""
    from app.core.deleted_vault_dirs import canonical_id, storage_root
    folder = (Path(root) if root is not None else storage_root()) / FOLDER
    before = (time.time() if now is None else now) - UNTOUCHED.total_seconds()
    done = Swept()
    try:
        entries = os.scandir(folder)
    except FileNotFoundError:
        return done                                     # nothing was ever stored here
    with entries:
        for entry in entries:
            if not p.time_left():
                break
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
    if done.files_removed:
        _record(p, done)
    return done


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
