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
counted: no release reads it as a newer envelope. The version is read as the browser reads it: JSON has one kind of
number, so 2, 2.0 and 2e0 are one version, and an escaped name is the name. Text that begins as an object but is too
deep to read here is counted as newer, since the browser may read it. Every route that stores an envelope takes one
of version 2 or later only in its writer's own spelling (``refused_spelling``), so a stored one says so in its first
bytes; the question below still reads every spelling an earlier release may have stored.
"""
from __future__ import annotations

import json
import re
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
# A version-1 envelope as its writer spells it, with no other "v" and no escape: such a row is not read at all
# (section 4 of the version-1 design). Any other row that names "v", or has an escape that could spell it, is read.
_VERSION_1_TEXT = '{"v":1,%'
_CANDIDATES_SQL = ("SELECT id, encrypted_private_key FROM user_keypairs "
                   "WHERE (encrypted_private_key LIKE :versioned "
                   "OR replace(encrypted_private_key, :escape, '') <> encrypted_private_key) "
                   "AND NOT (encrypted_private_key LIKE :first AND encrypted_private_key NOT LIKE :twice "
                   "AND replace(encrypted_private_key, :escape, '') = encrypted_private_key){after} "
                   "ORDER BY id LIMIT :batch")
BATCH = 200

# Read as the browser's JSON reads it: whatever the form of a number, it is a float, and a whole one is that integer.
_UNREADABLE = object()
# How a writer of this release begins an envelope of version N.
_WRITERS_FIRST_BYTES = re.compile(r'\{"v":([1-9][0-9]{0,8}),')


def _as_the_browser(digits: str):
    number = float(digits)
    return int(number) if number.is_integer() else number


def _read(value: str):
    """(the object or other value the text holds, whether a name is given twice in an object), as the browser reads
    it; (_UNREADABLE, False) for text too deep to read here; (None, False) for text that is not JSON."""
    twice = []

    def pairs(items):
        names = [name for name, _value in items]
        if len(set(names)) != len(names):
            twice.append(True)
        return dict(items)
    try:
        return json.loads(value, parse_int=_as_the_browser, parse_float=_as_the_browser,
                          object_pairs_hook=pairs), bool(twice)
    except RecursionError:
        return _UNREADABLE, False
    except ValueError:
        return None, False


def envelope_version(value) -> Optional[int]:
    """The version a stored envelope names in its ``v`` member, as the browser reads it, or None (no such member,
    not a whole number, or not a JSON object). Text too deep to read here, which the browser may read, is given
    ``NEWER_VERSION``."""
    if not isinstance(value, str) or ('"v"' not in value and "\\" not in value):
        return None
    obj, _twice = _read(value)
    if obj is _UNREADABLE:
        return NEWER_VERSION
    version = obj.get("v") if isinstance(obj, dict) else None
    return version if isinstance(version, int) and not isinstance(version, bool) else None


def refused_spelling(value) -> bool:
    """Whether a route that stores an envelope refuses ``value`` as malformed: text that begins as a JSON object, is
    of version 2 or later (``envelope_version``) and is not in its writer's own spelling, which begins with
    ``{"v":N,`` and gives no name twice. Text that begins as an object and is too deep to read here is taken only
    if it begins so, with N 2 or later. Text that is not an object, an older envelope and one of no known form are
    taken, as before."""
    if not isinstance(value, str) or not value.lstrip(" \t\r\n").startswith("{"):
        return False
    obj, twice = _read(value)
    if obj is _UNREADABLE:
        first = _WRITERS_FIRST_BYTES.match(value)
        return first is None or int(first.group(1)) < NEWER_VERSION
    version = envelope_version(value)
    if version is None or version < NEWER_VERSION:
        return False
    return twice or not value.startswith('{"v":%d,' % version)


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
        params = {"versioned": '%"v"%', "escape": chr(92), "first": _VERSION_1_TEXT, "twice": '%"v"%"v"%',
                  "batch": BATCH}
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
