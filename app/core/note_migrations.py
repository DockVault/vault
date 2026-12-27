"""Idempotent boot migration: seal any note/link content still stored in plaintext at rest.

Notes (title/body) and public note-link snapshots (title_snapshot/body_snapshot) predating the
at-rest sealing hold plaintext. Seal each in place under its per-row key. WITHOUT losing anything:
the read path decrypts on load and legacy plaintext is unaffected until this runs.

Reads the RAW column values with a COLUMN query (which does NOT fire the ORM load event, so an
already-sealed value is seen as its ciphertext, not the decrypted plaintext) and writes with a bulk
UPDATE (direct SQL, so it does NOT re-enter the before-flush seal event and double-seal). A value
that already carries the seal marker is left untouched whether or not it decrypts -- never
re-sealed -- so a boot on a MISMATCHED ENCRYPTION_KEY cannot double-encrypt it into permanent loss;
only genuinely unmarked plaintext is sealed. After the first run, and on a fresh DB, it changes nothing.

It runs at every start and reads every note, so only a few at a time (_a_few_at_a_time): a thousand rows were fetched
together, and with ninety-six long notes a vault of 448 MiB was ended by the system at every start, for good.
"""
# What of them is read together at most, unless one alone is longer.
BYTES_TOGETHER = 4 * 1024 * 1024
ROWS_TOGETHER = 500


def _a_few_at_a_time(db, model, columns, *only):
    """The ids of all rows (those ``only`` says), so many together that their ``columns`` stay within BYTES_TOGETHER.
    PostgreSQL tells the length of a value without reading it."""
    from sqlalchemy import func
    length = sum(func.coalesce(func.octet_length(column), 0) for column in columns)
    ids, together = [], 0
    for row_id, size in db.query(model.id, length).filter(*only).yield_per(1000):
        if ids and (together + size > BYTES_TOGETHER or len(ids) >= ROWS_TOGETHER):
            yield ids
            ids, together = [], 0
        ids.append(row_id)
        together += size
    if ids:
        yield ids


def backfill_note_content(db) -> int:
    """Seal any plaintext title/body (notes) and title_snapshot/body_snapshot (links). Returns the
    number of ROWS updated. Caller owns the transaction (this does not commit)."""
    from app.core.database import carries
    from app.core.models import Note, NoteLink
    from app.core.security import encrypt_note_field, is_note_sealed, decrypt_note_field

    rows_updated = 0
    skipped_undecryptable = 0
    for model, fields in ((Note, ("title", "body")), (NoteLink, ("title_snapshot", "body_snapshot"))):
        columns = [getattr(model, f) for f in fields]
        # Column query -> raw tuples, no entity load, so sealed values stay ciphertext here.
        rows = (row for ids in _a_few_at_a_time(db, model, columns)
                for row in db.query(model.id, *columns).filter(model.id.in_(ids)))
        for row in rows:
            row_id = row[0]
            updates = {}
            for i, field in enumerate(fields):
                value = row[i + 1]
                if not value:
                    continue                         # empty '' stays '' (read-old returns '')
                carries(db, value)
                if is_note_sealed(value):
                    # Already carries the seal marker: NEVER re-seal it, whether or not it decrypts.
                    # A genuine seal that will not open is exactly what a MISMATCHED ENCRYPTION_KEY
                    # looks like, and re-sealing it would double-encrypt the row under a key nobody
                    # keeps -- permanent, silent loss on a single wrong-key boot. It is also what a
                    # legacy plaintext value that happened to start with the marker looks like, and
                    # that case is already safe: the load listener leaves such a value as-is, and
                    # editing it re-seals it through the before-flush path. So leave it untouched --
                    # but COUNT the ones that will not decrypt, so the boot is loud about a probable
                    # key mismatch instead of silently lossy (matching the fail-safe read path).
                    try:
                        decrypt_note_field(row_id, value, field)
                    except Exception:                # noqa: BLE001 — marker present but won't open
                        skipped_undecryptable += 1
                    continue
                updates[getattr(model, field)] = encrypt_note_field(row_id, value, field)
            if updates:
                # Bulk UPDATE: direct SQL, does not re-enter the before-flush seal event.
                db.query(model).filter(model.id == row_id).update(updates, synchronize_session=False)
                rows_updated += 1
    if skipped_undecryptable:
        # Loud on purpose: a marked-but-undecryptable value almost always means the configured
        # ENCRYPTION_KEY does not match the data that sealed these rows. Leaving them untouched is
        # lossless (the correct key still opens them); re-sealing them would not be.
        print(
            "⚠ SECURITY: %d note/link field(s) carry the seal marker but do NOT decrypt with the "
            "current ENCRYPTION_KEY. They were LEFT UNCHANGED (never re-sealed). If the key is wrong, "
            "the content is intact under the correct one -- restore it. If the key is confirmed "
            "correct, these are legacy values that literally began with the marker (harmless; they "
            "seal on the next edit)." % skipped_undecryptable
        )
    return rows_updated


def drop_versions_kept_beside(db) -> int:
    """At each start, drop the encrypted versions that wait beside a readable text (Note.sealed_key with no sealed_at).
    An older release that ran meanwhile changes the text and knows nothing of what stands beside it, which must never
    take the place of a newer text. Nothing is lost: the text is the note, and its owner's browser encrypts it again.
    Returns how many. The caller commits."""
    from app.core.models import Note
    return db.query(Note).filter(Note.sealed_key.isnot(None), Note.sealed_at.is_(None)).update(
        {Note.sealed_key: None, Note.sealed_text: None, Note.sealed_key_sha384: None, Note.sealed_revision: None,
         Note.updated_at: Note.updated_at},
        synchronize_session=False)


def keep_what_was_written_over(db) -> int:
    """At each start, what an older release let somebody write into an encrypted note becomes a readable note of its
    own, and the words that stand in the encrypted one's place are put back; the encrypted note is as it was.

    Only a release started by force on encrypted notes can have done it (app/core/note_encryption_marker.py): it shows
    the words as if they were the note. A field left as it was is empty in the new note, and words only taken away make
    none. Such a release also counts its change as a revision, under which the encrypted text does not open: the note
    gets back the one it was encrypted for. A value that does not decrypt is left alone, as in backfill_note_content.
    Returns how many notes were made. The caller commits."""
    from app.core import note_encryption as ne
    from app.core.database import carries
    from app.core.models import Note
    from app.core.security import decrypt_note_field, encrypt_note_field, is_note_sealed

    made, words = 0, {"title": ne.PLACEHOLDER_TITLE, "body": ne.PLACEHOLDER_BODY}
    columns = [getattr(Note, field) for field in words]         # as they are stored, as in backfill_note_content
    encrypted = (Note.sealed_key.isnot(None), Note.sealed_at.isnot(None))
    db.query(Note).filter(*encrypted, Note.revision != Note.sealed_revision).update(
        {Note.revision: Note.sealed_revision, Note.updated_at: Note.updated_at}, synchronize_session=False)
    for ids in _a_few_at_a_time(db, Note, columns, *encrypted):
        for row_id, owner_id, *values in db.query(Note.id, Note.owner_id, *columns).filter(Note.id.in_(ids)).all():
            there = {}
            for field, value in zip(words, values):
                carries(db, value)
                try:
                    there[field] = decrypt_note_field(row_id, value, field) if is_note_sealed(value) else value or ""
                except Exception:  # noqa: BLE001 -- not opened by this key: not known to be anybody's words
                    break
            if len(there) < len(words) or there == words:
                continue
            written = {field: "" if there[field] == words[field] else there[field] for field in words}
            if any(written.values()):
                db.add(Note(owner_id=owner_id, adopted=True, **written))
                made += 1
            db.query(Note).filter(Note.id == row_id).update(
                {**{column: encrypt_note_field(row_id, words[column.key], column.key) for column in columns},
                 Note.updated_at: Note.updated_at}, synchronize_session=False)
        db.flush()
        db.expunge_all()
    return made


def put_back_among_the_received(db) -> int:
    """At each start, the copies that an older release let people add to their notes without opening them stand under
    "Sent to me" again. Adding one seals it anew as its owner's (POST /notes/{id}/adopt), which such a release cannot.
    Returns how many. The caller commits."""
    from app.core import note_encryption as ne
    from app.core.models import Note
    return db.query(Note).filter(Note.sealed_at.isnot(None), Note.adopted.is_(True),
                                 Note.sealed_key.startswith(ne.COPY_KEY_START, autoescape=True)).update(
        {Note.adopted: False, Note.updated_at: Note.updated_at}, synchronize_session=False)
