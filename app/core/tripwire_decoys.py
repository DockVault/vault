"""The three decoys of this deployment: where each is put, the one code path that reads the database's, its
rotation, and what the administrators' page says of each.

A decoy is a made-up secret put where no code path reads it for a response, so that a response holding its value
shows that something read what it should not have and printed it (app/core/tripwire_canary.py derives each value
from ENCRYPTION_KEY, by the decoy's id and epoch, and finds it in a body). There are three, each with its id (the only
thing a detection records of it):

    env-variable    BACKUP_ENCRYPTION_KEY_OLD in .env, which ``python dockvault.py setup`` writes (decoy_value there)
                    and no part of the vault reads. The container gets it with the rest of .env, so it is in the
                    environment of every process: a response that holds it shows that something printed the
                    environment.
    database-row    a row of the table backup_credentials (BackupCredentialDecoy in app/core/models.py), which only
                    this module reads: plant_table puts the row in place at the start, and puts it back when it was
                    changed; rotate puts it in place at a new epoch; row_status compares it, for the page, and says
                    only whether it is in place. A response that holds its secret shows that something dumped the
                    table.
    storage-file    the file .backup-credentials at the top of the storage volume, which docker-entrypoint.py writes
                    in its root phase (before the vault starts) and no part of the vault opens; the cleanup of
                    upload pieces reads only the _uploads folder beside it. A response that holds its secret shows
                    that something read the volume's files.

Every decoy is armed (``armed``: looked for) whether or not it is in place: its value is derived, so looking for one
not in place costs only the search, and a value copied before (in a backup restored elsewhere, say) is still a
signal. ``load`` is what the start runs (plant_at_start, in the process that does the start's database work): it
puts the row in place, looks at whether the file is there without opening it, and says what it found. It never stops
the start: a table that is missing (dropped, or never made) or a row that cannot be written leaves that decoy not in
place and says so, and the others stand.

Epochs and rotation. The .env variable and the file are put in place by the host's setup and the container's start,
at EPOCH, and stay there, so they are armed at EPOCH always. The row is the one decoy the vault puts in place itself,
so it is the one a rotation can move (ROTATABLE): ``rotate`` starts its next epoch and puts the row in place at it,
and the epoch before stays armed for tripwire_canary.GRACE_SECONDS (90 days) after the rotation that retired it, as a
value taken before the rotation is still a signal. A decoy is looked for at MAX_ARMED epochs at most, its own
included: a rotation that would make one more is refused until the oldest is past its grace, never retired early.
The epochs are kept in the row EPOCHS_KEY of system_settings: each rotatable decoy's epoch and, for each earlier epoch
still armed, when it was retired; never a value. A rotation asks for the step-up that guards a change of a detector's
mode (app/api/tripwire_router.py).

Each process looks for the decoys at its copy of the epochs (``held_epochs``): the start's step holds what it read,
the web server reads them again every REFRESH_SECONDS on a thread of its own (``start_refresh``), so a rotation made
in another process is looked for within that time, and a rotation holds its new epochs in its own process at once.
Until a copy was read, every decoy is armed at EPOCH alone. A copy that cannot be read keeps the one held before.

Nothing here writes a decoy's value to a log, the error output, an error's message or anything ``listing`` returns:
the log, the Activity page, the audit export and the administrators' page are themselves responses.
"""
from __future__ import annotations

import os
import stat
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Callable, Dict, Mapping, NamedTuple, Optional, Tuple

from app.core import tripwire_canary


class Decoy(NamedTuple):
    id: str          # stable: the only thing a detection records of the decoy
    where: str       # what it is, as an administrator reads it
    label: str


ENV_VARIABLE = Decoy("env-variable", "env", "A variable in .env that nothing reads")
DATABASE_ROW = Decoy("database-row", "table", "A row of a table that nothing reads")
STORAGE_FILE = Decoy("storage-file", "file", "A file on the storage volume that nothing opens")
DECOYS: Tuple[Decoy, ...] = (ENV_VARIABLE, DATABASE_ROW, STORAGE_FILE)

# The epoch every decoy is put in place and looked for at until a rotation moves it.
EPOCH = 1
# The decoys a rotation can move to a new epoch: those the vault puts in place itself.
ROTATABLE: Tuple[str, ...] = (DATABASE_ROW.id,)
# The row of system_settings that keeps the epochs of the rotatable decoys.
EPOCHS_KEY = "decoy_epochs"
# How often the web server reads the epochs again, in seconds.
REFRESH_SECONDS = 60.0
# The most epochs one decoy is looked for at, its own included. A rotation that would make one more is refused until
# the oldest is past its grace: an epoch is never retired early, and the filter's work per decoy stays bounded.
MAX_ARMED = 4

# Where each is put. The name in .env is dockvault.py's DECOY_ENV_KEY; the file's name is docker-entrypoint.py's
# _DECOY_NAME, in the folder it writes it to (the storage volume, settings.file_storage_path in the vault).
ENV_NAME = "BACKUP_ENCRYPTION_KEY_OLD"
FILE_NAME = ".backup-credentials"
# The decoy row's label in its table.
TABLE_LABEL = "offsite-backup"

# What load found of each decoy, and what the page says of it.
NOT_READ = "not read"          # the variable in .env is set: nothing reads it, by design
PLANTED = "planted"            # the row was not there and was written
IN_PLACE = "in place"          # the row, or the file, is there as it should be
REPLACED = "replaced"          # the row was there with another value and was written again
ABSENT = "absent"              # the file, or the row, is not there
NO_TABLE = "no table"          # the table is missing
NOT_PLANTED = "not planted"    # the row could not be read or written
NO_KEY = "no key"              # no ENCRYPTION_KEY to derive the decoys from
CHANGED = "changed"            # the row is there with another value: the next start puts it back


class Loaded(NamedTuple):
    armed: Tuple[Tuple[str, int], ...]     # (decoy id, epoch) for each decoy looked for
    status: Dict[str, str]                 # decoy id -> what load found of it


class Epochs(NamedTuple):
    current: int                 # the epoch the decoy is put in place at
    retired: Dict[int, float]    # each earlier epoch kept -> when a rotation retired it, in seconds (time.time())


class NotRotatable(ValueError):
    """A decoy a rotation cannot move (not one of ROTATABLE). Names the decoy, never a value."""


class RotationRefused(RuntimeError):
    """A rotation that could not be made, saying why in plain words; never a value."""


# --------------------------------------------------------------------------- the epochs

def _an_epoch(value) -> Optional[int]:
    if (isinstance(value, str) and 0 < len(value) <= 10 and value.isascii() and value.isdigit()
            and value == str(int(value))):
        value = int(value)
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= tripwire_canary.MAX_EPOCH:
        return value
    return None


def _a_time(value) -> Optional[float]:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value == value and abs(value) < 1e12:
        return float(value)
    return None


def parse_epochs(value) -> Dict[str, Epochs]:
    """The epochs of the rotatable decoys in ``value``, as EPOCHS_KEY stores them, each part checked: a decoy that is
    not rotatable, an epoch that is no number from 1 to MAX_EPOCH, and an earlier epoch that is no earlier one or has
    no time, are passed over. Never raises."""
    found: Dict[str, Epochs] = {}
    if not isinstance(value, Mapping):
        return found
    for decoy_id in ROTATABLE:
        entry = value.get(decoy_id)
        if not isinstance(entry, Mapping):
            continue
        current = _an_epoch(entry.get("epoch"))
        if current is None:
            continue
        retired: Dict[int, float] = {}
        raw = entry.get("retired")
        for epoch, when in (raw.items() if isinstance(raw, Mapping) else ()):
            epoch, when = _an_epoch(epoch), _a_time(when)
            if epoch is not None and epoch < current and when is not None:
                retired[epoch] = when
        found[decoy_id] = Epochs(current, retired)
    return found


def stored(epochs: Mapping[str, Epochs]) -> dict:
    """``epochs`` as EPOCHS_KEY stores them (JSON: each earlier epoch's number as text)."""
    return {decoy_id: {"epoch": entry.current,
                       "retired": {str(epoch): entry.retired[epoch] for epoch in sorted(entry.retired)}}
            for decoy_id, entry in sorted(epochs.items())}


_held: Dict[str, Mapping[str, Epochs]] = {"epochs": MappingProxyType({})}


def held_epochs() -> Mapping[str, Epochs]:
    """This process's copy of the epochs, as it stands: a refresh or a rotation replaces the object whole and never
    changes it in place, so a caller that built something from it compares this object (``is``) to tell whether the
    copy moved since. Empty until a copy was read: every decoy at EPOCH."""
    return _held["epochs"]


def hold(epochs: Mapping[str, Epochs]) -> None:
    """Replace this process's copy of the epochs with ``epochs`` (a new object, even when equal)."""
    _held["epochs"] = MappingProxyType(dict(epochs))


def epoch_of(decoy_id: str, epochs: Optional[Mapping[str, Epochs]] = None) -> int:
    """The epoch the decoy ``decoy_id`` is put in place at: a rotatable decoy's from ``epochs`` (by default this
    process's copy), EPOCH otherwise."""
    entry = (held_epochs() if epochs is None else epochs).get(decoy_id) if decoy_id in ROTATABLE else None
    return entry.current if entry is not None else EPOCH


def armed_epochs(decoy_id: str, epochs: Optional[Mapping[str, Epochs]] = None, *,
                 now: Optional[float] = None) -> Tuple[int, ...]:
    """The epochs the decoy ``decoy_id`` is looked for at, newest first: its own, and each earlier one retired less
    than the grace before ``now`` (tripwire_canary.armed_epochs)."""
    entry = (held_epochs() if epochs is None else epochs).get(decoy_id) if decoy_id in ROTATABLE else None
    if entry is None:
        return (EPOCH,)
    # A rotation never makes more than MAX_ARMED; a row changed by hand to hold more is read at the newest of them.
    return tripwire_canary.armed_epochs(entry.current, entry.retired, now=now)[:MAX_ARMED]


def armed(epochs: Optional[Mapping[str, Epochs]] = None) -> Tuple[Tuple[str, int], ...]:
    """Each decoy looked for, as (id, the epoch it is put in place at): every one of DECOYS."""
    return tuple((decoy.id, epoch_of(decoy.id, epochs)) for decoy in DECOYS)


def decoy_matcher(decoy_id: str, *, epochs: Optional[Mapping[str, Epochs]] = None, secret: Optional[str] = None,
                  now: Optional[float] = None) -> tripwire_canary.Matcher:
    """A matcher for the value of the decoy ``decoy_id`` at every epoch it is armed at, under the key of ``secret``
    (by default ENCRYPTION_KEY). Raises tripwire_canary.DecoyKeyUnavailable when there is no key."""
    key = tripwire_canary.decoy_key(secret)
    return tripwire_canary.Matcher(needle for epoch in armed_epochs(decoy_id, epochs, now=now)
                                   for needle in tripwire_canary.needles(decoy_id, epoch, key))


def matcher(secret: Optional[str] = None, *, epochs: Optional[Mapping[str, Epochs]] = None,
            now: Optional[float] = None) -> tripwire_canary.Matcher:
    """A matcher for every armed decoy's value at every epoch it is armed at, under the key of ``secret`` (by default
    ENCRYPTION_KEY). Raises tripwire_canary.DecoyKeyUnavailable when there is no key."""
    key = tripwire_canary.decoy_key(secret)
    return tripwire_canary.Matcher(needle for decoy_id, _epoch in armed(epochs)
                                   for epoch in armed_epochs(decoy_id, epochs, now=now)
                                   for needle in tripwire_canary.needles(decoy_id, epoch, key))


def _has_table(db, model) -> bool:
    from sqlalchemy import inspect as sa_inspect
    return sa_inspect(db.get_bind()).has_table(model.__tablename__)


def read_epochs(db, *, lock: bool = False) -> Dict[str, Epochs]:
    """The epochs kept (EPOCHS_KEY), checked (parse_epochs); empty when the table or the row is not there.
    ``lock``: read the row with its lock, for a caller that writes it next. Raises what the database raises."""
    from app.core.models import SystemSetting
    if not _has_table(db, SystemSetting):
        return {}
    query = db.query(SystemSetting).filter(SystemSetting.key == EPOCHS_KEY)
    row = (query.with_for_update() if lock else query).one_or_none()
    return parse_epochs(row.value if row is not None else None)


# --------------------------------------------------------------------------- the row

def _put_row(db, key: bytes, epoch: int) -> str:
    """Put the decoy row in place at ``epoch`` in ``db``'s transaction (PLANTED, IN_PLACE or REPLACED). Never
    commits; nothing is written when it is already in place."""
    from app.core.models import BackupCredentialDecoy as Row
    value = tripwire_canary.token(DATABASE_ROW.id, epoch, key)
    row = db.query(Row).filter(Row.label == TABLE_LABEL).one_or_none()
    if row is None:
        db.add(Row(label=TABLE_LABEL, secret=value, key_version=epoch))
        return PLANTED
    if row.secret == value and row.key_version == epoch:
        return IN_PLACE
    row.secret, row.key_version = value, epoch
    return REPLACED


def plant_table(db, secret: Optional[str] = None) -> str:
    """Put the decoy row in place in its table at its epoch, in its own transaction, and say what was found (PLANTED,
    IN_PLACE, REPLACED, NO_TABLE, NOT_PLANTED or NO_KEY). Nothing is written when the row is already as it should
    be, and nothing when its epoch cannot be read (a row rotated before is never put back at an older epoch). Never
    raises: a failure rolls the session back."""
    from app.core.models import BackupCredentialDecoy as Row
    try:
        key = tripwire_canary.decoy_key(secret)
    except tripwire_canary.DecoyKeyUnavailable:
        return NO_KEY
    try:
        if not _has_table(db, Row):
            return NO_TABLE
        found = _put_row(db, key, epoch_of(DATABASE_ROW.id, read_epochs(db, lock=True)))
        if found == IN_PLACE:
            db.rollback()
            return IN_PLACE
        db.commit()
        return found
    except Exception:  # noqa: BLE001 - a decoy never stops the start
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
        return NOT_PLANTED


def row_status(db, secret: Optional[str] = None, epochs: Optional[Mapping[str, Epochs]] = None) -> str:
    """Whether the decoy row is in place at its epoch (IN_PLACE), there with another value (CHANGED), not there
    (ABSENT), or its table missing (NO_TABLE); NO_KEY without a key. Reads, never writes; the value never leaves this
    function. Raises what the database raises."""
    from app.core.models import BackupCredentialDecoy as Row
    try:
        key = tripwire_canary.decoy_key(secret)
    except tripwire_canary.DecoyKeyUnavailable:
        return NO_KEY
    if not _has_table(db, Row):
        return NO_TABLE
    epoch = epoch_of(DATABASE_ROW.id, read_epochs(db) if epochs is None else epochs)
    row = db.query(Row.secret, Row.key_version).filter(Row.label == TABLE_LABEL).one_or_none()
    if row is None:
        return ABSENT
    in_place = row.secret == tripwire_canary.token(DATABASE_ROW.id, epoch, key) and row.key_version == epoch
    return IN_PLACE if in_place else CHANGED


# --------------------------------------------------------------------------- rotation

class Rotated(NamedTuple):
    decoy_id: str
    epoch: int                   # the new epoch
    previous: int                # the epoch it retired
    epochs: Dict[str, Epochs]    # every rotatable decoy's epochs after the rotation
    row: str                     # what putting the row in place found (PLANTED or REPLACED)


def check_rotatable(decoy_id) -> str:
    """``decoy_id`` when a rotation can move it; NotRotatable otherwise, saying why."""
    known = {decoy.id: decoy for decoy in DECOYS}
    if not isinstance(decoy_id, str) or decoy_id not in known:
        raise NotRotatable("no decoy has that id")
    if decoy_id not in ROTATABLE:
        raise NotRotatable(f"{decoy_id} is put in place by the host (dockvault.py setup, or the container's start) at "
                           f"epoch {EPOCH}, so it cannot be rotated here")
    return decoy_id


def _next_epoch(db, decoy_id: str, secret: Optional[str], now: float, *, lock: bool) -> tuple:
    """(the key, the epochs read, the epoch in force, the epochs retired within the grace) for rotating ``decoy_id``;
    raises what rotate raises when it would refuse."""
    from app.core.models import BackupCredentialDecoy as Row
    check_rotatable(decoy_id)
    try:
        key = tripwire_canary.decoy_key(secret)
    except tripwire_canary.DecoyKeyUnavailable:
        raise RotationRefused("there is no ENCRYPTION_KEY to derive the decoys from") from None
    if not _has_table(db, Row):
        raise RotationRefused("the decoy's table is missing; the next start makes it")
    epochs = read_epochs(db, lock=lock)
    before = epochs.get(decoy_id)
    previous = before.current if before is not None else EPOCH
    if previous >= tripwire_canary.MAX_EPOCH:
        raise RotationRefused("the decoy has no epoch left")
    retired = {epoch: when for epoch, when in (before.retired if before is not None else {}).items()
               if now - when < tripwire_canary.GRACE_SECONDS}
    if len(retired) + 1 >= MAX_ARMED:
        oldest = min(retired, key=lambda epoch: (retired[epoch], epoch))
        until = datetime.fromtimestamp(retired[oldest] + tripwire_canary.GRACE_SECONDS, tz=timezone.utc)
        raise RotationRefused(f"the decoy is already looked for at {MAX_ARMED} epochs, the most there can be; the "
                              f"oldest, epoch {oldest}, is looked for until {until:%Y-%m-%d %H:%M} UTC, and the "
                              f"decoy can be rotated again after that")
    return key, epochs, previous, retired


def precheck_rotation(db, decoy_id: str, *, secret: Optional[str] = None, now: Optional[float] = None) -> None:
    """Raise what rotate would raise now (NotRotatable, RotationRefused), reading without a lock and writing nothing:
    so a rotation that would be refused is refused before the second factor is spent on it."""
    _next_epoch(db, decoy_id, secret, time.time() if now is None else now, lock=False)


def rotate(db, decoy_id: str, *, secret: Optional[str] = None, now: Optional[float] = None) -> Rotated:
    """Start the next epoch of the decoy ``decoy_id``, in ``db``'s transaction: its epochs kept with the one before
    retired at ``now`` (and an earlier one retired the grace or more before ``now`` dropped: it is armed no more), and
    its row put in place at the new epoch. Reads the epochs with their row's lock, so two rotations at once take turns.
    Flushes, never commits: the caller commits with the audit row, then holds the epochs (hold).

    Raises NotRotatable for a decoy a rotation cannot move, and RotationRefused when there is no key, the decoy's
    table is missing, no epoch is left, or the decoy is already looked for at MAX_ARMED epochs (an epoch is never
    retired before its grace is over to make room)."""
    from app.core import settings_store
    now = time.time() if now is None else now
    key, epochs, previous, retired = _next_epoch(db, decoy_id, secret, now, lock=True)
    retired[previous] = now
    epochs[decoy_id] = Epochs(previous + 1, retired)
    settings_store.write(db, EPOCHS_KEY, stored(epochs))
    row = _put_row(db, key, previous + 1)
    db.flush()
    return Rotated(decoy_id, previous + 1, previous, epochs, row)


# --------------------------------------------------------------------------- the start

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


def env_status() -> str:
    """NOT_READ when the decoy variable is in this process's environment (from .env), ABSENT when it is not: setup
    writes it, and an update or a setup that keeps an older .env does not. Only its name is looked for: the value is
    never read."""
    return NOT_READ if ENV_NAME in os.environ else ABSENT


def load(db, *, storage_root=None, secret: Optional[str] = None) -> Loaded:
    """Put the decoy row in place, look at the decoy file, and say what was found of each decoy, with the decoys
    armed; this process holds the epochs read. Never raises."""
    status = {
        ENV_VARIABLE.id: env_status(),
        DATABASE_ROW.id: plant_table(db, secret),
        STORAGE_FILE.id: file_status(storage_root),
    }
    refresh_epochs(lambda: db, close=False)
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


# --------------------------------------------------------------------------- the copy of the epochs

# Readings of the epochs that failed, by the error's type (the copy held before stays).
REFRESH_FAILURES: Counter = Counter()
_refresher: Optional[threading.Thread] = None
_refresher_stop = threading.Event()


def _default_session_factory():
    # Never the call that initializes this process's runtime (see database.started_session).
    from app.core.database import started_session
    return started_session()


def refresh_epochs(session_factory: Optional[Callable[[], object]] = None, *, close: bool = True) -> bool:
    """Read the epochs and hold them in this process. Never raises: a reading that fails is counted in
    REFRESH_FAILURES and keeps the copy held before. ``close``: end the session's transaction and close it after."""
    try:
        db = (session_factory or _default_session_factory)()
    except Exception as exc:  # noqa: BLE001 - the copy held last stands
        REFRESH_FAILURES[type(exc).__name__] += 1
        return False
    try:
        epochs = read_epochs(db)
    except Exception as exc:  # noqa: BLE001
        REFRESH_FAILURES[type(exc).__name__] += 1
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
        return False
    finally:
        if close:
            for end in (db.rollback, db.close):
                try:
                    end()
                except Exception:  # noqa: BLE001
                    pass
    hold(epochs)
    return True


def start_refresh(session_factory=None, *, interval: float = REFRESH_SECONDS) -> threading.Thread:
    """Read the epochs now and again every ``interval`` seconds on a daemon thread of this process (the web server's;
    the SFTP server reads no response). Safe to call again: the thread running is kept."""
    global _refresher
    if _refresher is not None and _refresher.is_alive():
        return _refresher
    _refresher_stop.clear()

    def run():
        refresh_epochs(session_factory)
        while not _refresher_stop.wait(interval):
            refresh_epochs(session_factory)

    _refresher = threading.Thread(target=run, name="decoy-epochs-refresh", daemon=True)
    _refresher.start()
    return _refresher


def stop_refresh() -> None:
    """End the reading of the epochs (a process on its way out, and tests)."""
    _refresher_stop.set()


# --------------------------------------------------------------------------- the page

def _iso(when: Optional[float]) -> Optional[str]:
    if when is None:
        return None
    try:
        return datetime.fromtimestamp(when, timezone.utc).replace(microsecond=0, tzinfo=None).isoformat() + "Z"
    except (OverflowError, OSError, ValueError):
        return None


def last_hit(db, decoy_id: str) -> Optional[dict]:
    """The latest detection the audit log still holds as a row that names the decoy ``decoy_id``: when, by which
    detector, and whether it matched an entry marked expected; None when there is none. A self-test names no decoy of
    these. Raises what the database raises."""
    from app.core import tripwire
    from app.core.models import AuditLog
    actions = (tripwire.RESPONSE_HIT, tripwire.DECOY_PRESENTED, tripwire.EXPECTED)
    row = (db.query(AuditLog.timestamp, AuditLog.action, AuditLog.resource_id)
           .filter(AuditLog.action.in_(actions), AuditLog.resource_type == "detector",
                   AuditLog.details["decoy_id"].as_string() == decoy_id)
           .order_by(AuditLog.timestamp.desc()).first())
    if row is None:
        return None
    at = row.timestamp.replace(microsecond=0).isoformat() + "Z" if row.timestamp is not None else None
    return {"at": at, "detector": row.resource_id, "expected": row.action == tripwire.EXPECTED}


def listing(db, *, storage_root=None, secret: Optional[str] = None, now: Optional[float] = None) -> dict:
    """What the administrators' page shows: whether the response filter runs, what each of its detectors does, and
    for each decoy its id, what and where it is, whether it is in place, its epoch, since when, the epochs it is armed
    at, whether it can be rotated here, and the last detection that named it. Never a value. Raises what the database
    raises."""
    from app.core import response_tripwire, tripwire
    epochs = read_epochs(db)
    now = time.time() if now is None else now
    status = {ENV_VARIABLE.id: env_status(), DATABASE_ROW.id: row_status(db, secret, epochs),
              STORAGE_FILE.id: file_status(storage_root)}
    decoys = []
    for decoy in DECOYS:
        entry = epochs.get(decoy.id) if decoy.id in ROTATABLE else None
        since = entry.retired.get(entry.current - 1) if entry is not None else None
        decoys.append({"id": decoy.id, "where": decoy.where, "label": decoy.label, "status": status[decoy.id],
                       "epoch": epoch_of(decoy.id, epochs), "since": _iso(since),
                       "armed_epochs": list(armed_epochs(decoy.id, epochs, now=now)),
                       "rotatable": decoy.id in ROTATABLE, "last_hit": last_hit(db, decoy.id)})
    return {"filter": response_tripwire.ON if response_tripwire.switched_on() else response_tripwire.OFF,
            "modes": {detector_id: tripwire.mode(detector_id) for detector_id in
                      (response_tripwire.RESPONSE_HIT_ID, response_tripwire.PRESENTED_ID)},
            "grace_days": int(tripwire_canary.GRACE_SECONDS // 86400), "max_armed": MAX_ARMED, "decoys": decoys}
