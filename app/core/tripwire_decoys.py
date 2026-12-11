"""The three decoys of this deployment: where each is put, and the one code path that reads the database's.

A decoy is a made-up secret put where no code path reads it for a response, so that a response holding its value
shows that something read what it should not have and printed it (app/core/tripwire_canary.py derives each value
from ENCRYPTION_KEY, by the decoy's id and epoch, and finds it in a body). There are three, each with its id (the only
thing a detection records of it):

    env-variable    BACKUP_ENCRYPTION_KEY_OLD in .env, which ``python dockvault.py setup`` writes (decoy_value there)
                    and no part of the vault reads. The container gets it with the rest of .env, so it is in the
                    environment of every process: a response that holds it shows that something printed the
                    environment.
    database-row    a row of the table backup_credentials (BackupCredentialDecoy in app/core/models.py), which only
                    plant_table here reads: it puts the row in place at the start, and puts it back when it was
                    changed. A response that holds its secret shows that something dumped the table.
    storage-file    the file .backup-credentials at the top of the storage volume, which docker-entrypoint.py writes
                    in its root phase (before the vault starts) and no part of the vault opens; the cleanup of
                    upload pieces reads only the _uploads folder beside it. A response that holds its secret shows
                    that something read the volume's files.

Every decoy is armed (``armed``: looked for) at EPOCH, whether or not it is in place: its value is derived, so
looking for one not in place costs only the search, and a value copied before (in a backup restored elsewhere, say)
is still a signal. ``load`` is what the start runs (plant_at_start, in the process that does the start's database
work): it puts the row in place, looks at whether the file is there without opening it, and says what it found.
It never stops the start: a table that is missing (dropped, or never made) or a row that cannot be written
leaves that decoy not in place and says so, and the others stand.

Nothing here writes a decoy's value to a log, the error output or an error's message: the log, the Activity page and
the audit export are themselves responses.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Dict, NamedTuple, Optional, Tuple

from app.core import tripwire_canary


class Decoy(NamedTuple):
    id: str          # stable: the only thing a detection records of the decoy
    where: str       # what it is, as an administrator reads it
    label: str


ENV_VARIABLE = Decoy("env-variable", "env", "A variable in .env that nothing reads")
DATABASE_ROW = Decoy("database-row", "table", "A row of a table that nothing reads")
STORAGE_FILE = Decoy("storage-file", "file", "A file on the storage volume that nothing opens")
DECOYS: Tuple[Decoy, ...] = (ENV_VARIABLE, DATABASE_ROW, STORAGE_FILE)

# The epoch every decoy is put in place and looked for at. A rotation would start a new one.
EPOCH = 1

# Where each is put. The name in .env is dockvault.py's DECOY_ENV_KEY; the file's name is docker-entrypoint.py's
# _DECOY_NAME, in the folder it writes it to (the storage volume, settings.file_storage_path in the vault).
ENV_NAME = "BACKUP_ENCRYPTION_KEY_OLD"
FILE_NAME = ".backup-credentials"
# The decoy row's label in its table.
TABLE_LABEL = "offsite-backup"

# What load found of each decoy.
NOT_READ = "not read"          # the variable in .env: nothing reads it, by design
PLANTED = "planted"            # the row was not there and was written
IN_PLACE = "in place"          # the row, or the file, is there as it should be
REPLACED = "replaced"          # the row was there with another value and was written again
ABSENT = "absent"              # the file is not there
NO_TABLE = "no table"          # the table is missing
NOT_PLANTED = "not planted"    # the row could not be read or written
NO_KEY = "no key"              # no ENCRYPTION_KEY to derive the decoys from


class Loaded(NamedTuple):
    armed: Tuple[Tuple[str, int], ...]     # (decoy id, epoch) for each decoy looked for
    status: Dict[str, str]                 # decoy id -> what load found of it


def armed() -> Tuple[Tuple[str, int], ...]:
    """Each decoy looked for, as (id, epoch): every one of DECOYS, at EPOCH."""
    return tuple((decoy.id, EPOCH) for decoy in DECOYS)


def matcher(secret: Optional[str] = None) -> tripwire_canary.Matcher:
    """A matcher for every armed decoy's value, under the key of ``secret`` (by default ENCRYPTION_KEY). Raises
    tripwire_canary.DecoyKeyUnavailable when there is no key."""
    return tripwire_canary.matcher([decoy_id for decoy_id, _epoch in armed()], EPOCH, secret=secret)


def file_path(storage_root=None) -> Path:
    """Where the decoy file is: at the top of the storage volume (``storage_root``, by default
    settings.file_storage_path)."""
    if storage_root is None:
        from app.core.config import settings
        storage_root = settings.file_storage_path
    return Path(storage_root) / FILE_NAME


def file_status(storage_root=None) -> str:
    """IN_PLACE when the decoy file is a regular file, ABSENT otherwise. The file is never opened."""
    try:
        return IN_PLACE if stat.S_ISREG(os.lstat(file_path(storage_root)).st_mode) else ABSENT
    except (OSError, ValueError):
        return ABSENT


def plant_table(db, secret: Optional[str] = None) -> str:
    """Put the decoy row in place in its table, in its own transaction, and say what was found (PLANTED, IN_PLACE,
    REPLACED, NO_TABLE, NOT_PLANTED or NO_KEY). Nothing is written when the row is already as it should be. Never
    raises: a failure rolls the session back."""
    from sqlalchemy import inspect as sa_inspect

    from app.core.models import BackupCredentialDecoy as Row
    try:
        key = tripwire_canary.decoy_key(secret)
    except tripwire_canary.DecoyKeyUnavailable:
        return NO_KEY
    try:
        if not sa_inspect(db.get_bind()).has_table(Row.__tablename__):
            return NO_TABLE
        value = tripwire_canary.token(DATABASE_ROW.id, EPOCH, key)
        row = db.query(Row).filter(Row.label == TABLE_LABEL).one_or_none()
        if row is None:
            db.add(Row(label=TABLE_LABEL, secret=value, key_version=EPOCH))
            found = PLANTED
        elif row.secret == value and row.key_version == EPOCH:
            db.rollback()
            return IN_PLACE
        else:
            row.secret, row.key_version = value, EPOCH
            found = REPLACED
        db.commit()
        return found
    except Exception:  # noqa: BLE001 - a decoy never stops the start
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
        return NOT_PLANTED


def load(db, *, storage_root=None, secret: Optional[str] = None) -> Loaded:
    """Put the decoy row in place, look at the decoy file, and say what was found of each decoy, with the decoys
    armed. Never raises."""
    status = {
        ENV_VARIABLE.id: NOT_READ,
        DATABASE_ROW.id: plant_table(db, secret),
        STORAGE_FILE.id: file_status(storage_root),
    }
    return Loaded(armed(), status)


def describe(loaded: Loaded) -> str:
    """One line saying what load found, by decoy id, never a value."""
    return ", ".join(f"{decoy_id} {loaded.status.get(decoy_id, '?')}" for decoy_id, _epoch in loaded.armed)


def plant_at_start() -> Optional[Loaded]:
    """The start's step (in the process that does the start's database work): load, in a session of its own, and one
    line on the output saying what was found. Never raises; None when it could not run."""
    try:
        from app.core.database import get_db_context
        with get_db_context() as db:
            loaded = load(db)
    except Exception as exc:  # noqa: BLE001 - a decoy never stops the start
        print(f"⚠ The decoys were not checked at the start ({type(exc).__name__})")
        return None
    print(f"[OK] Decoys: {describe(loaded)}")
    return loaded
