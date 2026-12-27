"""The row that keeps a release that does not read version-3 key wraps from starting while one exists.

``older-releases-refuse-version-3-wraps`` is one of the rows of app/core/rollback_markers.py: written in the
transaction of the first ``key_wraps`` row, of any kind, removed by itself when no row is left, at each start, by the
pruner's pass and before downgrade-blockers answers. This module is its question, its words and the names of what
reads its rows.

The table exists from 0.41.0, but no release up to 0.43 reads it: no route serves a row to a client, and nothing
keeps the rows in step when a vault's keys or members change. A release that does not read the rows opens a vault
only through its classical wraps, serves none of its version-3 wraps, and leaves them behind when it rotates a key or
removes a member. So the version this row asks for is above every release that has no reader (Row.introduced in
app/core/rollback_markers.py): 0.44.0, and READERS below names none. The commit that brings the reader names it in
READERS and has the row ask for the release that ships it; a release without one raises the row above itself. The
test of the markers' readers ties the two.
"""
from __future__ import annotations

KEY = "older-releases-refuse-version-3-wraps"
# The table the question reads, where it exists.
TABLES = ("key_wraps",)

REASON = ("Vaults here hold post-quantum key wraps. A release before {introduced} does not read them: it serves none "
          "of them, opens those vaults only through their classical wraps, and leaves the post-quantum wraps behind "
          "when it changes a vault's keys or members.")
UNDO = ("This cannot be undone. Restore a backup taken before the first post-quantum key wrap was made. Started anyway "
        "under ALLOW_START_ON_NEWER_DATA, it opens a vault that has classical wraps through them, and a vault "
        "that has only post-quantum wraps not at all; the release that wrote the post-quantum wraps sets them "
        "in order again when it runs.")

# What reads the rows in this tree, as "path:function": none yet. The browser can open a version-3 wrap
# (static/js/ecc_crypto.js), but no route hands it one.
READERS = ()


def holds(db, now=None) -> bool:
    """Whether any version-3 wrap exists, whatever its kind."""
    from app.core import pq_wrap_marker
    return pq_wrap_marker._any_row(db, "key_wraps")
