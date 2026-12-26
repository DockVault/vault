"""A file copied or moved by the browser between two vaults of which at least one is zero-knowledge.

The server cannot make such a copy: it cannot read what a zero-knowledge vault holds, nor write what one may hold. So
the browser reads the file (the download route), opens or encrypts it, and stores it in the other vault as an upload
(static/js/between-vaults.js). The server is asked twice about it:

* before, POST /vaults/{vault_id}/files/{file_id}/carry: whether this may be done at all (carry_refusal), and how long
  the file is, as stored and as a person knows it. That it is read is recorded here once, and not again for each piece
  (reading_is_said);
* after, POST .../carried: the copy is stored. It is recorded, and for a move the original is removed, only while the
  copy stands, only when the server itself finds the two equally long (lengths), and only while the original has the
  name the copy got (name_mark).

The second one gives nobody a right they lack: removing the original asks for the same rights as deleting it. Its checks
are there so that a copy that ended half way, or was made of another file, does not cost anyone the only whole one. They
compare lengths, not contents: a page that stores other bytes of the same length is not noticed here.

What a person who downloads a file and uploads it by hand can do is not stopped here; the settings' own text says so.
"""
from __future__ import annotations

import hashlib
import os
from datetime import datetime, timedelta
from typing import NamedTuple, Optional

from sqlalchemy import or_

from app.core.security import EncryptionError, GcmChunkStreamReader, is_gcm_chunk_stream
from app.core.upload_attempt_header import V2_CONTENT_HEADER_BYTES, V2_CONTENT_PREFIX

# What each piece of a version-2 zero-knowledge file has beside the plaintext: a 12-byte nonce and a 16-byte tag. The
# older kind is one such piece without a header.
SEAL_BYTES = 28
CHUNK_LEAST, CHUNK_MOST = 4096, 8 * 1024 * 1024

BOTH_ORDINARY = "Neither of these is a zero-knowledge vault. Copy or move the file the usual way."
SAME_VAULT_MOVE = "The file is in this vault already. Move it to the other folder the usual way."
OWN_PASSWORD = "This file has a password of its own, which a copy would lose. It was left where it is."
NOT_ALLOWED = ("Files of a zero-knowledge vault may not be copied or moved to an ordinary vault. An administrator "
               "decided this.")
MUST_STAY = "You have to keep your files in zero-knowledge vaults, so this file cannot go to an ordinary one."
UNREADABLE = "This file is damaged where it is now, so it was not copied."
SIZES_DIFFER = ("The copy is not as long as the original, so nothing was removed. Both are still there: delete the "
                "copy and try again.")
CHANGED = "The original is not the file that was copied any more, so nothing was removed. Both are still there."
NO_COPY = "The copy is not in the vault it went to any more, so nothing was removed. The file is still where it was."
RENAMED = "It was renamed while it was being copied, so nothing was removed. Both are still there."
BOTH_GONE = ("Neither the original nor the copy is there any more. Somebody may have moved or deleted them since the "
             "file was copied.")


class Lengths(NamedTuple):
    stored: int                 # as the server keeps and sends it
    plain: int                  # as a person knows it


def name_mark(enc_name, name) -> str:
    """What tells one name of a file from its next: made of its row's own values, the sealed name where there is one."""
    return hashlib.sha256((enc_name or name or "").encode("utf-8", "surrogatepass")).hexdigest()[:32]


def zero_knowledge(vault) -> bool:
    return getattr(vault, "type", "standard") == "zero_knowledge"


def plain_length(stored: int, head: bytes) -> Optional[int]:
    """How long the plaintext of a zero-knowledge file is, from its stored length and its first 28 bytes, which nothing
    seals and no key is needed for. None where no file of either format has that length."""
    if head[:len(V2_CONTENT_PREFIX)] != V2_CONTENT_PREFIX:
        return stored - SEAL_BYTES if stored >= SEAL_BYTES else None
    if len(head) < V2_CONTENT_HEADER_BYTES:
        return None
    chunk = int.from_bytes(head[8:12], "big")
    if not CHUNK_LEAST <= chunk <= CHUNK_MOST:
        return None
    body, each = stored - V2_CONTENT_HEADER_BYTES, chunk + SEAL_BYTES
    if body < SEAL_BYTES:
        return None
    pieces = (body + each - 1) // each
    if body - (pieces - 1) * each < SEAL_BYTES or (pieces > 1 and body - (pieces - 1) * each == SEAL_BYTES):
        return None             # a last piece too short to be one, or an empty one after others
    return body - pieces * SEAL_BYTES


def ends_with_it(db, file) -> list:
    """What hangs on a file and ends when it is moved, since its copy is a new file: ``end_date``, and ``shared`` for a
    share or a public link of it that still opens."""
    from app.core.models import PublicLink, Share
    now = datetime.utcnow()
    shared = (db.query(Share.id).filter(Share.target_file_id == file.id, Share.status == "active",
                                        Share.expires_at > now).first()
              or db.query(PublicLink.id).filter(
                  PublicLink.target_file_id == file.id, PublicLink.revoked.is_(False),
                  or_(PublicLink.expires_at.is_(None), PublicLink.expires_at > now)).first())
    return (["shared"] if shared else []) + (["end_date"] if file.expires_at is not None else [])


def _holds(blob, where, file) -> Optional[int]:
    """How many bytes of a file of an ordinary vault its bytes on the disk hold; None where they are too few."""
    if is_gcm_chunk_stream(where):
        return GcmChunkStreamReader(blob, file.vault_id, file.id).total_length
    # The oldest kind does not say how much it holds, but it is always longer than that.
    stored = int(file.size_bytes or 0)
    return stored if os.fstat(blob.fileno()).st_size > stored or not stored else None


def lengths(file, vault, storage_root) -> Optional[Lengths]:
    """Both lengths of a stored file; None where it cannot be told (damaged, or its bytes are missing). The bytes of a
    zero-knowledge file are as long on the disk as its row says; what an ordinary one holds there is counted from its
    records, none of which is read or opened."""
    stored = int(file.size_bytes or 0)
    where = storage_root / file.storage_path
    try:
        with open(where, "rb") as blob:
            if not zero_knowledge(vault):
                return Lengths(stored, stored) if _holds(blob, where, file) == stored else None
            head = blob.read(V2_CONTENT_HEADER_BYTES)
            if os.fstat(blob.fileno()).st_size != stored:
                return None
    except (OSError, EncryptionError):
        return None
    plain = plain_length(stored, head)
    return None if plain is None else Lengths(stored, plain)


def carry_refusal(db, user, source, dest, *, action: str, must_use_zero_knowledge) -> Optional[str]:
    """Why ``user`` may not have a file carried from the vault ``source`` to ``dest``, or None. Asked before and after.
    The rights on each vault are the caller's to ask; ``must_use_zero_knowledge()`` is asked only where it matters."""
    from app.core import rooms, zero_knowledge_leaving_settings
    if not zero_knowledge(source) and not zero_knowledge(dest):
        return BOTH_ORDINARY
    same = str(source.id) == str(dest.id)
    if same and action == "move":
        return SAME_VAULT_MOVE
    # As for a copy the server makes (VaultService._stream_copy_file_record).
    if source.room_id is not None and not same:
        if dest.room_id != source.room_id:
            return rooms.STAYS_IN_ROOM
        why = rooms.copy_refusal(db, user, source, dest)
        if why:
            return why
    if rooms.download_refused(db, user, source.id):
        return rooms.PREVIEW_ONLY
    if zero_knowledge(source) and not zero_knowledge(dest):
        if must_use_zero_knowledge():
            return MUST_STAY
        if not zero_knowledge_leaving_settings.may_leave():
            return NOT_ALLOWED
    return None


# A request for a piece of a file that is being carried says so (X-Carried-File: 1). It is believed for this long after
# /carry.
READ_WITHIN = timedelta(hours=12)


def reading_is_said(db, user, file_id, address=None) -> bool:
    """Whether the activity has it already that this account, with this credential, began to read the file to carry it
    to another vault. Then a piece needs no row of its own: a file of 2 GB is 64 of them. A request that only says that
    it is such a piece is recorded as any other."""
    from app.core.models import AuditLog
    from app.core.audit_privacy import shorten
    # As the row keeps it: whole, shortened, or not at all (then the account is all there is to go by).
    here = {address, shorten(address)}
    rows = (db.query(AuditLog.details, AuditLog.ip_address, AuditLog.recorded)
            .filter(AuditLog.user_id == user.id, AuditLog.resource_id == str(file_id),
                    AuditLog.action == "file_download", AuditLog.timestamp > datetime.utcnow() - READ_WITHIN,
                    AuditLog.temp_credential_id == getattr(user, "_temp_cred_id", None)).all())
    return any(isinstance(details, dict) and details.get("via") == "browser"
               and (ip or (recorded or {}).get("ip") or address) in here for details, ip, recorded in rows)


# How long after a file was asked for (carry_file) its copy can still be said to be there: longer than a sign-in lasts.
SAID_WITHIN = timedelta(days=7)


def already_said(db, account, file_id, new_file_id) -> tuple:
    """(whether the activity has it that this account began to take the file out of a zero-knowledge vault, whether it
    has this very copy of it), both of the last days."""
    from app.core.models import AuditLog
    rows = (db.query(AuditLog.action, AuditLog.details)
            .filter(AuditLog.user_id == account, AuditLog.resource_id == str(file_id),
                    AuditLog.action.in_(("file_leaving_zero_knowledge", "file_copied_to_ordinary",
                                         "file_moved_to_ordinary", "file_copy", "file_move")),
                    AuditLog.timestamp > datetime.utcnow() - SAID_WITHIN).all())
    return (any(action == "file_leaving_zero_knowledge" for action, _ in rows),
            any(isinstance(details, dict) and details.get("new_file_id") == str(new_file_id) for _, details in rows))
