"""The row that keeps a release before 0.41.0 from starting while post-quantum keys or newer envelopes exist.

``older-releases-refuse-pq-wraps`` is one of the rows of app/core/rollback_markers.py: written in the transaction
that makes its state hold, removed when it ends, at each start, by the pruner's pass and before downgrade-blockers
answers. This module is its question and its words.

It holds while either of these exists: a hybrid key of a person (``user_key_components``, whatever its status), or
a private-key envelope of version 2 or later (``user_keypairs``). An earlier release reads neither. Started anyway
(ALLOW_START_ON_NEWER_DATA), it cannot change the passphrase of a person whose envelope is newer or export their
recovery kit, and its kit restore overwrites that envelope, losing the post-quantum key it holds. It also switches
member key rows on again without counting the activation, so a failure report made before a person was removed
does not lapse when that release adds them back. A version-3 wrap (``key_wraps``) has a row of its own
(app/core/pq_key_wraps_marker.py): this release reads keys and envelopes, not wraps.

The envelope is a JSON object whose ``v`` member names its version (docs/design/vault-private-key-envelope-v2.md,
section 2); an object without one is the earlier, unversioned shape. A value that is not such an object is not
counted: no release reads it as a newer envelope.
"""
from __future__ import annotations

import json
from typing import Optional

from sqlalchemy import text

KEY = "older-releases-refuse-pq-wraps"
# The table the question always reads; the newer table of keys is read where it exists.
TABLES = ("user_keypairs",)

REASON = ("People here hold post-quantum keys or private-key envelopes in the newer format. A release before "
          "{introduced} reads neither: it cannot change such a person's passphrase or export their recovery kit, "
          "and its recovery kit restore overwrites the newer envelope, losing the post-quantum key it holds.")
# Shown by an older image after its own opening words ("To go back to this version, first undo it with the newer
# version:"), so what to do comes first: nothing undoes it in place.
UNDO = ("This cannot be undone. Restore a backup taken before the first post-quantum key was made. Under "
        "ALLOW_START_ON_NEWER_DATA, do not restore anyone from a recovery kit. A person it removes and adds back keeps "
        "the failure reports they made before.")

# What reads keys and newer envelopes in this tree, as "path:function": the browser's reader of a version-2
# envelope, the hybrid key's seed in it, and the change of passphrase that keeps it.
READERS = ("static/js/ecc_crypto.js:parsePrivateEnvelope", "static/js/ecc_crypto.js:hybridKeyOfEnvelope",
           "static/js/zk-hybrid-keys.js:changePassphrase")

# The first envelope version an earlier release cannot use.
NEWER_VERSION = 2
# A version-1 envelope as its writer spells it: such a row is not read at all (section 4 of the version-1 design).
_VERSION_1_TEXT = '{"v":1,%'
_CANDIDATES_SQL = ("SELECT id, encrypted_private_key FROM user_keypairs WHERE encrypted_private_key LIKE :versioned "
                   "AND encrypted_private_key NOT LIKE :first{after} ORDER BY id LIMIT :batch")
BATCH = 200


def envelope_version(value) -> Optional[int]:
    """The version a stored envelope names in its ``v`` member, or None (no such member, not an integer, or not a
    JSON object)."""
    if not isinstance(value, str) or '"v"' not in value:
        return None
    try:
        obj = json.loads(value)
    except (ValueError, RecursionError):
        return None
    version = obj.get("v") if isinstance(obj, dict) else None
    return version if isinstance(version, int) and not isinstance(version, bool) else None


def is_newer_envelope(value) -> bool:
    """Whether ``value`` is an envelope an earlier release cannot use: version 2 or later."""
    version = envelope_version(value)
    return version is not None and version >= NEWER_VERSION


def _any_row(db, table: str) -> bool:
    from app.core import rollback_markers
    return rollback_markers._has_table(db, table) and \
        db.execute(text(f"SELECT 1 FROM {table} LIMIT 1")).first() is not None


def newer_envelope_exists(db) -> bool:
    """Whether a stored envelope is of version 2 or later. Read in batches; the rows a version-1 writer wrote are
    left out by the database, so only an envelope of another spelling is parsed here."""
    after = None
    while True:
        params = {"versioned": '%"v"%', "first": _VERSION_1_TEXT, "batch": BATCH}
        if after is not None:
            params["after"] = after
        rows = db.execute(text(_CANDIDATES_SQL.format(after="" if after is None else " AND id > :after")),
                          params).all()
        if any(is_newer_envelope(value) for _id, value in rows):
            return True
        if len(rows) < BATCH:
            return False
        after = rows[-1][0]


def holds(db, now=None) -> bool:
    """Whether a hybrid key or a newer envelope exists."""
    return _any_row(db, "user_key_components") or newer_envelope_exists(db)
