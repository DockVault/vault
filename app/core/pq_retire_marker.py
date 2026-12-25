"""The row that tells a release that does not read version-3 wraps that some zero-knowledge vaults hold data only
post-quantum key wraps open.

``older-releases-refuse-pq-only-vaults`` is one of the rows of app/core/rollback_markers.py: written in the
transaction that makes its state hold, removed when it ends, at each start, by the pruner's pass and before
downgrade-blockers answers. This module is its question and its words.

It holds while a data-key epoch of a zero-knowledge vault that has no version-2 wrap left is still used by a file's
content, a folder's name, the vault's own name, or something a legal hold kept of the vault: an earlier release
cannot open those, and its owner key reset would leave them behind. An epoch has a version-2 wrap while an active
member row of that epoch holds one, or, in a hierarchical vault, while the vault's team-key entry for the epoch is
there and an active team-key row of its generation holds a version-2 wrap. Only a vault that took part in the
post-quantum work is asked (a version-3-only epoch or a retirement recorded, or a member row retired): a classical
vault keeps its own rules. A vault whose current epoch was made version-3 only holds as well, used or not: what is
written next is written under it.

It ends by itself once nothing uses such an epoch. Only the changes that can start it are watched (a vault's epochs
and team keys, a member row retired, switched off or removed); a file or name that goes, or is sealed again under an
epoch that has its version-2 wrap, ends it at the pruner's next pass or the next start, the safe side.

Which vaults are asked. The start, the pruner's pass and downgrade-blockers ask about every vault that took part
(holds). The commit of a transaction that changed vaults or member rows asks first about the vaults it touched
(holds_among, given by vaults_of); only when none of them holds and the row is there does it ask about the others
(holds_beside), stopping at the first that holds. When the row is not there, no other vault held at the last
answer, and only a change seen by the commit of its own transaction can start one, so the answer is the same as
asking about them all. A change the session cannot tie to a vault (a statement run without the ORM, a row whose
vault was not loaded) asks about every vault, as before.

The version it asks for is above every release that has no reader of such a vault (Row.introduced in
app/core/rollback_markers.py): 0.43.0, since no release up to 0.42 serves a version-3 wrap, so none of them can open
one either. READERS names none. The commit that brings the reader names it there and has the row ask for the release
that ships it; a release without one raises the row above itself.
"""
from __future__ import annotations

import json
import uuid
from typing import Optional

from sqlalchemy import bindparam, text

KEY = "older-releases-refuse-pq-only-vaults"
TABLES = ("vaults", "vault_member_keys", "files", "folders")

REASON = ("Some zero-knowledge vaults hold files or names that only post-quantum key wraps open. A release before "
          "{introduced} cannot open them, and an owner key reset there would leave them behind.")
# Shown by an older image after its own opening words, as pq_wrap_marker.UNDO is: what to do first, then what a reset
# there does, in the words of REASON (it leaves them behind: they stay sealed under the epochs it cannot open).
UNDO = ("This cannot be undone. Restore a backup taken before the first post-quantum key was made. An owner key reset "
        "in an older release would leave these files and names behind.")
# What opens such a vault in this tree, as "path:function": none yet. The browser can open a version-3 wrap
# (static/js/ecc_crypto.js), but no route hands it one.
READERS = ()

# The vaults that took part in the post-quantum work; {among} keeps to some vaults or leaves some out (_rows). A
# vault's retired rows are found through idx_vault_member_key_retired.
_CANDIDATES = ("SELECT v.id, v.dek_version, v.v3_only_epoch, v.key_wrapping_mode, v.team_key, v.enc_name, "
               "v.name_key_version FROM vaults v WHERE v.type = 'zero_knowledge' AND ("
               "v.v3_only_epoch IS NOT NULL OR v.retirement_epoch IS NOT NULL "
               "OR EXISTS (SELECT 1 FROM vault_member_keys k WHERE k.vault_id = v.id AND k.retired_at IS NOT NULL))"
               "{among} ORDER BY v.id")
CANDIDATES_SQL = _CANDIDATES.format(among="")
# A vault whose current epoch was made version-3 only holds, whatever it keeps: one statement finds one.
_CURRENT_V3_ONLY = ("SELECT v.id FROM vaults v WHERE v.type = 'zero_knowledge' AND v.v3_only_epoch = v.dek_version"
                    "{among} LIMIT 1")
# The columns the questions read: a database whose start has not added them yet holds none.
_COLUMNS = (("vaults", "v3_only_epoch"), ("vaults", "retirement_epoch"), ("vault_member_keys", "retired_at"))


def _as_epoch(value) -> int:
    """An epoch as the vault's retire counts it: absent means 1, anything that is not a whole number too."""
    if value is None:
        return 1
    try:
        return int(value)
    except (TypeError, ValueError):
        return 1


def _metadata_epoch(meta) -> int:
    return _as_epoch(meta.get("key_version", 1) if isinstance(meta, dict) else 1)


def epochs_in_use(db, vault_id, enc_name, name_key_version) -> set:
    """The data-key epochs the vault's data is sealed under: each file's content, each folder's name, the vault's
    own sealed name, and what a legal hold kept of it (the same sources as the vault's retire of old epochs)."""
    from app.core import kept_tables
    from app.core.models import File, Folder
    vid = uuid.UUID(str(vault_id))
    used = {_as_epoch(row[0]) for row in db.query(File.encryption_metadata["key_version"].as_string())
            .filter(File.vault_id == vid).distinct()}
    used |= {_as_epoch(row[0]) for row in db.query(Folder.name_key_version).filter(Folder.vault_id == vid).distinct()}
    if enc_name:
        used.add(_as_epoch(name_key_version))
    kept_files, kept_folders, kept_names = kept_tables.kept_epochs(db, vid)
    used |= {_metadata_epoch(meta) for meta in kept_files}
    used |= {_as_epoch(epoch) for epoch in (*kept_folders, *kept_names)}
    return used


def epochs_with_version_2(db, vault_id, mode, team_key) -> set:
    """The data-key epochs of the vault that still have a version-2 wrap an earlier release can open."""
    from app.core.key_wrap_algorithms import DIRECT_DEK_ALGOS, TEAMPRIV_ALGOS
    from app.core.models import VaultMemberKey
    rows = (db.query(VaultMemberKey.key_version, VaultMemberKey.wrapping_algorithm)
            .filter(VaultMemberKey.vault_id == uuid.UUID(str(vault_id)), VaultMemberKey.is_active.is_(True),
                    VaultMemberKey.encrypted_dek.isnot(None)).distinct().all())
    # A row without a label was written before labels (the column's default is the first direct label).
    direct = {_as_epoch(epoch) for epoch, algo in rows if algo is None or algo in DIRECT_DEK_ALGOS}
    if mode != "hierarchical":
        return direct
    generations = {_as_epoch(epoch) for epoch, algo in rows if algo in TEAMPRIV_ALGOS}
    try:
        entries = json.loads(team_key) if team_key else {}
    except (TypeError, ValueError):
        entries = {}
    if not isinstance(entries, dict):
        entries = {}
    for epoch, entry in entries.items():
        if isinstance(entry, dict) and entry.get("wrapped_dek") \
                and _as_epoch(entry.get("team_key_version", 1)) in generations:
            direct.add(_as_epoch(epoch))
    return direct


def _ready(db) -> bool:
    from app.core import rollback_markers as rbm
    return all(rbm._has_column(db, table, column) for table, column in _COLUMNS)


def _rows(db, sql: str, vault_ids=None, *, inside: bool = True) -> list:
    """The rows of ``sql`` for the vaults ``vault_ids`` (inside) or for every other vault; all vaults when None."""
    if vault_ids is None:
        return db.execute(text(sql.format(among=""))).all()
    from app.core.models import Vault
    among = " AND v.id IN :ids" if inside else " AND v.id NOT IN :ids"
    statement = text(sql.format(among=among)).bindparams(
        bindparam("ids", expanding=True, type_=Vault.__table__.c.id.type))
    return db.execute(statement, {"ids": [uuid.UUID(str(vid)) for vid in vault_ids]}).all()


def _vault_holds(db, row) -> bool:
    vid, dek_version, v3_only, mode, team_key, enc_name, name_epoch = row
    if v3_only is not None and v3_only == dek_version:
        return True
    return bool(epochs_in_use(db, vid, enc_name, name_epoch) - epochs_with_version_2(db, vid, mode, team_key))


def holds_among(db, vault_ids, now=None) -> bool:
    """Whether one of the vaults ``vault_ids`` keeps data under an epoch with no version-2 wrap left, or has its
    current epoch made version-3 only. A vault that is gone, or is not zero-knowledge, holds nothing."""
    if not vault_ids or not _ready(db):
        return False
    return any(_vault_holds(db, row) for row in _rows(db, _CANDIDATES, vault_ids))


def holds_beside(db, vault_ids, now=None) -> bool:
    """Whether a vault other than ``vault_ids`` holds: first a vault whose current epoch is version-3 only, found by
    one statement, then the others one at a time, up to the first that holds."""
    if not _ready(db):
        return False
    left_out = set(vault_ids) or None
    if _rows(db, _CURRENT_V3_ONLY, left_out, inside=False):
        return True
    return any(_vault_holds(db, row) for row in _rows(db, _CANDIDATES, left_out, inside=False))


def holds(db, now=None) -> bool:
    """Whether a zero-knowledge vault keeps data under an epoch with no version-2 wrap left, or its current epoch was
    made version-3 only: every vault asked. A database whose start has not added the columns yet holds none."""
    return holds_beside(db, ())


def vaults_of(obj, which: int) -> Optional[set]:
    """The vaults a new (0), deleted (1) or changed (2) vault or member row written by the ORM is about: the vault
    itself; a member row's vault, and the vault it was moved from. None when they cannot be told (a value not
    loaded, or a row moved to another vault without its old one loaded): then every vault is asked."""
    from sqlalchemy import inspect as sa_inspect
    table = getattr(type(obj), "__tablename__", None)
    column = {"vaults": "id", "vault_member_keys": "vault_id"}.get(table)
    if column is None:
        return None
    state = sa_inspect(obj)
    history = state.attrs[column].history
    if which == 2 and history.added and not history.deleted and not history.unchanged:
        return None
    found = {vid for vid in (*history.added, *history.unchanged, *history.deleted) if vid is not None}
    if not found and table == "vaults" and state.identity:
        found = {state.identity[0]}
    return found or None
