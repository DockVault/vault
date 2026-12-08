"""The directories of deleted vaults: the pruner removes what a vault's deletion left on the disk.

A vault's deletion commits its rows, then removes its directory ({storage}/<vault id>) as a best effort
(app/services/vault_service.py: delete_vault, and remove_vault_dir for the server's operator deleting a person). A
directory stays behind when the process stops between the two, when the legal-hold check cannot be made, or when the
removal fails part way. This job, one of the pruner's (app/core/retention.py), removes such a directory later,
through the same gate as the deletion: VaultService._destroy_vault_dir, which asks the legal holds first and keeps
the directory when they keep anything of the vault, or when it cannot ask.

A directory goes only when every one of these holds:

- its name is a vault id as the vault writes one: a UUID in its canonical form, ``name == str(uuid.UUID(name))``.
  ``_uploads``, ``.sftp_tmp``, an upper-case or braced spelling, anything else: never touched;
- it is a directory itself (``os.lstat``), not a link to one, and its resolved parent is the resolved storage root
  (a Windows junction lstat reads as a directory; its resolved parent is wherever it points);
- the id is a deleted vault's: the vaults table's trigger records every deleted vault's id in retired_object_ids,
  kind 3, in the deleting transaction (app/api/api_server.py), and an id there is never issued again;
- no vaults row has the id;
- the deletion is more than GRACE old (an upload that passed its checks just before the deletion committed may make
  the directory again a moment later, and is long over by then);
- the gate agrees.

A UUID directory with neither a vaults row nor a retired vault id (a deletion older than the ledger, a copy put
there by hand, something nobody can explain) is counted, said and never removed.

Bounded: a pass removes at most MAX_PER_PASS directories, and hands none to the gate once its time is up; the rest
wait for the next pass. Only removals count against the cap: a directory the gate keeps (a hold, a check that could
not be made, a removal that failed) does not, so directories kept at the front of the order never keep the others
waiting, and the pass's time bounds how many it asks about.

The removal is shutil.rmtree. On Linux (the image) it works through file descriptors
(shutil.rmtree.avoids_symlink_attacks): it refuses a link given to it and never follows one inside the tree. On
Windows it refuses a link or a junction given to it, and removes one inside the tree without following it. This job
never hands it a link, and checks each directory again just before it does.

It writes one ``retention_pruned`` audit row for a pass that removed something: how many directories were looked at,
removed and left, the bytes that came back, and how many could not be explained. No names: a directory's name is a
vault id, which the row of the vault's deletion already holds.
"""
from __future__ import annotations

import os
import stat
import uuid
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Optional

JOB = "deleted_vault_dirs"
# How long after a vault's deletion its directory may go.
GRACE = timedelta(hours=1)
# The most directories one pass removes (those the gate keeps do not count); the rest wait for later passes.
MAX_PER_PASS = 100
# Ids asked about in one statement.
_CHUNK = 500

# The count of unexplained directories this process said last, so the same count is not said every pass.
_said_unexplained: Optional[int] = None


@dataclass
class Swept:
    scanned_dirs: int = 0
    dirs_removed: int = 0
    bytes_reclaimed: int = 0
    dirs_left: int = 0
    dirs_unexplained: int = 0
    # Removable directories this pass did not reach (its cap, or its time); the next pass goes on.
    dirs_waiting: int = 0


def storage_root() -> Path:
    from app.core.config import settings
    return Path(settings.file_storage_path)


def canonical_id(name: str) -> Optional[uuid.UUID]:
    """The vault id ``name`` is, when it is one as the vault writes it (canonical, lower case); otherwise None."""
    try:
        vid = uuid.UUID(name)
    except (ValueError, TypeError, AttributeError):
        return None
    if str(vid) != name:
        return None
    return vid


def plain_directory(root: Path, name: str) -> bool:
    """Whether ``root / name`` is a directory itself, not a link to one, directly in ``root`` once both are
    resolved."""
    path = root / name
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISDIR(st.st_mode):
        return False
    try:
        return path.resolve(strict=True).parent == root.resolve(strict=True)
    except (OSError, RuntimeError):
        return False


def _tree_bytes(path: Path) -> int:
    """The bytes of the files under ``path``, following no link."""
    total, todo = 0, [path]
    while todo:
        here = todo.pop()
        try:
            with os.scandir(here) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink() or getattr(entry, "is_junction", lambda: False)():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            todo.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def _candidates(root: Path) -> tuple:
    """(names of the plain UUID directories in ``root``, sorted; how many entries were looked at)."""
    names = []
    looked = 0
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                looked += 1
                if canonical_id(entry.name) is not None and plain_directory(root, entry.name):
                    names.append(entry.name)
    except FileNotFoundError:
        return [], 0
    return sorted(names), looked


def _ledger(db, ids: list) -> tuple:
    """({ids a vaults row has}, {retired vault id: when it was spent}) of ``ids``."""
    from app.core.models import RetiredObjectId, Vault
    live, retired = set(), {}
    for start in range(0, len(ids), _CHUNK):
        chunk = ids[start:start + _CHUNK]
        live.update(r[0] for r in db.query(Vault.id).filter(Vault.id.in_(chunk)).all())
        retired.update((r[0], r[1]) for r in db.query(RetiredObjectId.id, RetiredObjectId.spent_at).filter(
            RetiredObjectId.id.in_(chunk), RetiredObjectId.kind == RetiredObjectId.KIND_VAULT).all())
    return live, retired


def _gate(db):
    """The vault service whose _destroy_vault_dir removes a deleted vault's directory (the legal-hold check first)."""
    from app.core.authorization import PermissionService
    from app.services.vault_service import VaultService
    return VaultService(db, PermissionService(db))


def sweep(p, *, root: Optional[Path] = None) -> Swept:
    """One pass of the job (see the module's text). ``p`` is the pruner's Pass."""
    global _said_unexplained
    from app.core import retention
    root = Path(root) if root is not None else storage_root()
    done = Swept()
    names, done.scanned_dirs = _candidates(root)
    if names:
        named = {uuid.UUID(n): n for n in names}
        with p.transaction() as db:
            live, retired = _ledger(db, list(named))
        cutoff = p.now - GRACE
        due = []
        for vid, name in named.items():
            if vid in live:
                continue
            spent = retired.get(vid)
            if spent is None:
                done.dirs_unexplained += 1
                continue
            if spent < cutoff:
                due.append((spent, name, vid))
        # Oldest deletion first. A retired id is never issued again, so what the ledger said stays true.
        due.sort()
        for _spent, name, vid in due:
            # Removals count against the cap, not what the gate keeps; the pass's time bounds the asking.
            if done.dirs_removed >= MAX_PER_PASS or not p.time_left():
                done.dirs_waiting += 1
                continue
            # The entry checked again just before: it may have changed since the scan.
            if canonical_id(name) != vid or not plain_directory(root, name):
                continue
            size = _tree_bytes(root / name)
            with p.transaction() as db:
                removed = _gate(db)._destroy_vault_dir(vid)
            if removed:
                done.dirs_removed += 1
                done.bytes_reclaimed += size
            else:
                done.dirs_left += 1
    if done.dirs_unexplained and done.dirs_unexplained != _said_unexplained:
        retention._say(f"The pruner left {done.dirs_unexplained} directories named as vaults in the storage as they "
                       "are: no vault has them, and no vault's deletion was recorded under their names")
    _said_unexplained = done.dirs_unexplained
    if done.dirs_removed:
        _record(p, done)
    return done


def _record(p, done: Swept) -> None:
    """The pass's retention_pruned row, in a transaction of its own (the directories are gone already)."""
    from app.services.audit_logger import AuditLogger
    details = {"job": JOB, "scanned_dirs": done.scanned_dirs, "dirs_removed": done.dirs_removed,
               "bytes_reclaimed": done.bytes_reclaimed, "dirs_left": done.dirs_left,
               "dirs_unexplained": done.dirs_unexplained}
    try:
        with p.transaction() as db:
            db.add(AuditLogger(db).build_row(action="retention_pruned", status="success", resource_type="directory",
                                             resource_id=JOB, details=details))
    except Exception as exc:  # noqa: BLE001 -- the directories are gone whether or not the row is written
        from app.core import retention
        retention._say(f"Warning: the record of the {JOB} job's pass was not written ({type(exc).__name__})")
