"""The row that keeps a release that does not read encrypted notes from starting while one exists.

``older-releases-refuse-encrypted-notes`` is one of the rows of app/core/rollback_markers.py: written in the transaction
that makes the first note encrypted, removed by itself when none is left, at each start, by the pruner's pass and before
downgrade-blockers answers. This module is its question, its words and the names of what reads such a note.

A note whose encrypted version only stands beside its readable text does not hold it: the text is still the note. One
that was sent to somebody does, from the moment it is sent.
"""
from __future__ import annotations

KEY = "older-releases-refuse-encrypted-notes"
# The table the question reads, where it exists.
TABLES = ("notes",)

REASON = ("People here have notes that were encrypted in their browser. A release before {introduced} cannot show "
          "them: each one appears as two lines of placeholder text, and what somebody writes there goes to the server "
          "unencrypted.")
UNDO = ("Only the people themselves can undo it: ask each of them to turn encryption off for their notes, on the page "
        "of their encryption key, or delete them, and to add the encrypted notes that were sent to them to their own "
        "notes or delete them. Or restore a backup taken before the first note was encrypted. "
        "Started anyway under ALLOW_START_ON_NEWER_DATA, the encrypted notes are kept unread; when DockVault "
        "{version} or later runs again they are there as before, and what was written over them is a note of its own.")

# What reads the rows in this tree, as "path:function": the server hands them out, the browser opens them.
READERS = ("app/api/api_server.py:_note_dict", "static/js/ecc_crypto.js:openNote",
           "static/js/ecc_crypto.js:openNoteCopy")


def holds(db, now=None) -> bool:
    """Whether any note is encrypted."""
    from sqlalchemy import select

    from app.core import rollback_markers
    from app.core.models import Note
    return rollback_markers._has_column(db, "notes", "sealed_at") and db.execute(
        select(Note.id).where(Note.sealed_key.isnot(None), Note.sealed_at.isnot(None)).limit(1)).first() is not None
