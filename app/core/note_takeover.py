"""The notes a person had before they chose to encrypt them: what of them is still to do, for the client task
``notes.encrypt`` (app/core/client_tasks.py; the browser's half is static/js/notes-takeover.js).

The task is started by the person's own choice (PUT /notes/encryption-choice), and again by the same choice said once
more: their app does so when it finds readable notes though the choice is on, written by an older page or left while
the deployment had turned the encryption off. Whether it is done is read from the notes, never from what an app says.
"""
from __future__ import annotations

KEY, VERSION = "notes.encrypt", 1


def _readable(db, user_id):
    from app.core.models import Note
    return db.query(Note.id).filter(Note.owner_id == user_id, Note.adopted.is_(True), Note.sealed_at.is_(None))


def _wants(db, user_id) -> bool:
    """Whether this person's notes are to be encrypted: they chose so, and the deployment lets them."""
    from app.core import note_encryption_settings
    from app.core.models import UserPreference
    kept = db.query(UserPreference.preferences).filter(UserPreference.user_id == user_id).scalar()
    return (note_encryption_settings.offered() and isinstance(kept, dict)
            and kept.get(note_encryption_settings.CHOICE) == "on")


def is_done(db, *, user_id, vault_id=None) -> bool:
    """No readable note is left that is to be encrypted. A person who thought better of it leaves nothing to do."""
    return not _wants(db, user_id) or _readable(db, user_id).first() is None


def are_words_of(note, sha256: str) -> bool:
    """Whether ``sha256`` is of the title and the text ``note`` has now: of their JSON array, as the browser writes it
    (wordsOf() in static/js/notes-encrypted.js)."""
    import hashlib
    import json
    words = json.dumps([note.title or "", note.body or ""], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(words.encode("utf-8", "surrogatepass")).hexdigest() == sha256


def keeps_old(db, note) -> bool:
    """Whether the encrypted version beside ``note``'s readable text is whole and of the text's own revision, so that
    the text can be given up for it. The note is held by the caller."""
    from app.core import note_encryption
    if note.sealed_key is None or note.sealed_text is None or note.sealed_revision != note.revision:
        return False
    text = note.sealed_text
    return text.startswith(note_encryption.TEXT_HEADER) and note_encryption.block_of(len(text)) is not None


def start(db, user_id) -> None:
    """The person chose to have their notes encrypted: their app is to take the readable ones, if there are any. A task
    that was done begins again. In the choice's own transaction."""
    from app.core import client_tasks
    task = client_tasks.task_for(KEY, VERSION)
    if task is None or is_done(db, user_id=user_id):
        return
    row = client_tasks.start_unit(db, task, user_id=user_id)
    # As a report of "done" that is being written now leaves it.
    db.refresh(row, with_for_update=True)
    if row.state == "done":
        row.state, row.completed_at, row.cursor = "pending", None, None
        row.items_done, row.items_total, row.attempts, row.last_error_code = 0, None, 0, None
        db.flush()
