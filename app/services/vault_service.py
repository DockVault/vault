"""
File and vault management service.
Handles file encryption, storage, and hierarchical password protection.
"""
import os
import shutil
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Optional, List, NamedTuple, Tuple, BinaryIO
import functools
import uuid
import mimetypes

from sqlalchemy.orm import Session
from sqlalchemy import and_, not_, or_, func, select
from sqlalchemy.exc import IntegrityError, InvalidRequestError
from sqlalchemy.orm.exc import ObjectDeletedError, StaleDataError

from app.core.models import User, Vault, Folder, File, VaultPermissionEnum
from app.core import durable_write, file_expiry
from app.core import item_names, kept_tables, part_files, removal_notes
from app.core.safe_log import safe_event
from app.core.security import (
    encrypt_file_content, decrypt_file_content,
    calculate_file_checksum, verify_file_integrity,
    hash_password, sanitize_filename, ObjectChangedDuringRead
)
from app.core.authorization import VAULT_NOT_FOUND, PermissionService, PermissionDeniedError
from app.core.config import settings
from app.core.database import redis_client
from app.services.encrypted_file_storage import EncryptedFileStorage, overwrite

import contextlib
import contextvars

# The X-Vault-Passcode header value for the CURRENT HTTP request, captured by a pure-ASGI middleware
# (see api_server.VaultPasscodeMiddleware) and read by get_vault. A contextvar so a temp-credential
# passcode can be redeemed at the single get_vault chokepoint WITHOUT threading a second header through
# every file endpoint (the vault password is threaded explicitly; the passcode rides this instead).
# None for SFTP / requests without the header.
_vault_passcode_ctx = contextvars.ContextVar("vault_passcode", default=None)


def current_vault_passcode():
    """The X-Vault-Passcode for the current request, or None."""
    return _vault_passcode_ctx.get()


def set_current_vault_passcode(value):
    """Set the request's X-Vault-Passcode (middleware only); returns a token to reset with."""
    return _vault_passcode_ctx.set(value)


def reset_current_vault_passcode(token):
    _vault_passcode_ctx.reset(token)


def _seal_named_object(vault, obj, is_file: bool) -> None:
    """Encrypt a File/Folder name (and a File's MIME) at rest for STANDARD vaults and set
    the per-vault blind index, then NULL the plaintext columns. No-op for zero-knowledge /
    non-standard vaults (their names are left as-is / handled client-side later).

    The object MUST already have its id assigned (the cipher key is per-(vault_id, id)).
    The plaintext is restored in-memory by the model's load/refresh decrypt events, so a
    caller that reads the name right after sealing must refresh() the object first.
    """
    if getattr(vault, 'type', 'standard') != 'standard':
        return
    from app.core.security import encrypt_object_field, name_blind_index
    if is_file:
        if obj.original_name is not None:
            obj.enc_name = encrypt_object_field(obj.vault_id, obj.id, obj.original_name, 'name')
            obj.name_bi = name_blind_index(obj.vault_id, obj.original_name)
        if obj.mime_type:
            obj.enc_mime = encrypt_object_field(obj.vault_id, obj.id, obj.mime_type, 'mime')
        obj.original_name = None
        obj.name = None
        obj.mime_type = None
    else:
        if obj.name is not None:
            obj.enc_name = encrypt_object_field(obj.vault_id, obj.id, obj.name, 'name')
            obj.name_bi = name_blind_index(obj.vault_id, obj.name)
        obj.name = None


def _seal_file_checksum(file) -> None:
    """Seal a file's content checksum at rest: store the AES-GCM blob in enc_checksum and NULL the
    plaintext checksum_sha256. UNLIKE the name, the checksum is server-computed for EVERY file (ZK and
    Standard) -- it is never a browser blob -- so this runs for all files, and the load event always
    decrypts it back for the ETag/MAC derivation and integrity read. The file MUST already have its id
    assigned (the cipher key is per-(vault_id, id)). No-op if there is no id/vault_id/checksum yet."""
    if getattr(file, 'id', None) is None or getattr(file, 'vault_id', None) is None \
            or not getattr(file, 'checksum_sha256', None):
        return
    from app.core.security import encrypt_object_field
    file.enc_checksum = encrypt_object_field(file.vault_id, file.id, file.checksum_sha256, 'checksum')
    file.checksum_sha256 = None


def _seal_vault_name(vault, name):
    """Seal a STANDARD vault's name at rest: store the AES-GCM blob in `enc_name` and NULL the
    plaintext `name` column, mirroring _seal_named_object for files/folders. A vault is its own
    cipher scope, so the key is per-(vault.id, vault.id). The load/refresh event restores `name`
    in-memory, so a caller that reads it right after sealing must refresh() the object first (every
    write site here commits + refreshes). No-op for ZK vaults (name browser-sealed later), for a
    vault without an id yet, and for a None name.

    The standard-only guard comes FIRST, before any assignment: a zero-knowledge vault seals its name
    in the browser and sets its non-secret label directly at creation, so this helper must NEVER
    write a plaintext name onto a non-standard vault -- a mis-call with a real name could otherwise
    land it in the clear (the server is the enforcement boundary for the ZK guarantee).
    """
    if getattr(vault, 'type', 'standard') != 'standard' or getattr(vault, 'id', None) is None \
            or name is None:
        return
    vault.name = name
    from app.core.security import encrypt_object_field
    vault.enc_name = encrypt_object_field(vault.id, vault.id, name, 'name')
    vault.name = None


def _seal_vault_description(vault, description):
    """Seal a STANDARD vault's DESCRIPTION at rest: store the AES-GCM blob in `enc_description` and
    NULL the plaintext `description` column, mirroring _seal_vault_name (same per-(vault.id, vault.id)
    scope, field 'description'). The load/refresh event restores `description` in-memory. No-op for a
    ZK vault (its description is browser-sealed into a zk2: enc_description), a vault without an id
    yet, and a None/empty description.

    Standard-only guard FIRST, before any assignment, for the same reason as _seal_vault_name: a
    zero-knowledge vault's description is sealed in the browser, so this helper must NEVER write a
    plaintext description onto a non-standard vault.
    """
    if getattr(vault, 'type', 'standard') != 'standard' or getattr(vault, 'id', None) is None \
            or not description:
        return
    from app.core.security import encrypt_object_field
    vault.enc_description = encrypt_object_field(vault.id, vault.id, description, 'description')
    vault.description = None


def name_is(model, vault_id, name: str, *also):
    """The rows of `model` (File|Folder) called `name` in a vault whose names the server knows: by the per-vault blind
    index, and, among rows from before names were sealed, by the name in the clear (and by ``also``, more columns that
    may hold it). A sealed row has none in the clear, so only rows without an index are asked for one: with a plain
    "or" no index can answer, and every row of the folder is read to look up one name."""
    from app.core.security import name_blind_index
    clear = model.original_name if model is File else model.name
    return or_(model.name_bi == name_blind_index(vault_id, name),
               and_(model.name_bi.is_(None), or_(*(column == name for column in (clear, *also)))))


def _name_match_filter(model, vault, name: str):
    """SQLAlchemy filter matching `model` (File|Folder) rows whose name equals `name`.

    STANDARD vaults store the plaintext name NULL and match on the per-vault blind index;
    a not-yet-backfilled legacy row still matches on its plaintext column (name_is).
    Non-standard (ZK/legacy) vaults match on the plaintext column directly."""
    plain_col = model.original_name if model is File else model.name
    if getattr(vault, 'type', 'standard') == 'standard':
        return name_is(model, vault.id, name)
    return plain_col == name


def name_as_kept(db, vault_id, folder_id, name: Optional[str]) -> str:
    """The stored name that ``name`` stands for in a folder (None: the vault's root) of a vault whose names the server
    knows: ``name`` itself where a file or a folder there has exactly that one, else ``name`` without its control
    characters (item_names.as_given), which is how a name is kept today.

    A file from before those characters were taken out on every way in still has them, and ``a<TAB>b.txt`` may stand
    beside ``ab.txt``. Whoever asks for the first, to read, write over, rename or delete it, must never get the second.
    One that has expired counts too: it is not found, and nothing else is taken for it."""
    kept = item_names.as_given(name)
    if not name or kept == name or '\0' in name:            # the database can store no NUL, so nothing has one
        return kept
    there = (db.query(File.id).filter(File.vault_id == vault_id, File.folder_id == folder_id,
                                      name_is(File, vault_id, name)).first()
             or db.query(Folder.id).filter(Folder.vault_id == vault_id, Folder.parent_folder_id == folder_id,
                                           name_is(Folder, vault_id, name)).first())
    return name if there is not None else kept


def vaults_stored_bytes(db) -> int:
    """Total stored bytes across all active vaults in this deployment (one deployment =
    one customer org): the bytes their counters hold."""
    from sqlalchemy import func as _f
    return int(db.query(_f.coalesce(_f.sum(Vault.total_size_bytes), 0)).filter(
        Vault.is_active == True  # noqa: E712
    ).scalar() or 0)


def deployment_storage_used(db) -> int:
    """What the deployment's storage limit counts: the active vaults' stored bytes, and the bytes
    legal holds keep (app/core/kept_tables.py). A file deleted from a vault under a hold leaves the
    vault's counters but stays on the disk until its purge, so without them a member of a held vault
    could fill the disk past the limit by uploading and deleting in turn. A vault's own size limit
    does not count them: nobody using the vault can remove them."""
    return vaults_stored_bytes(db) + kept_tables.kept_bytes(db)


def deployment_storage_limit_bytes(db):
    """The EFFECTIVE deployment-wide limit on stored bytes, or None when unlimited.

    Two layers: MAX_STORAGE_GB is the deployment's hard ceiling, and an administrator may save
    a lower live limit ('deployment_storage_limit_gb' in the global settings blob) from the
    admin panel. A settings read that fails falls back to the env ceiling alone rather than to
    'unlimited' — a database hiccup must not quietly remove the storage limit."""
    from app.core import settings_store, storage_quota
    stored = None
    try:
        stored = settings_store.global_settings(db).get("deployment_storage_limit_gb")
    except Exception:
        stored = None
    return storage_quota.deployment_limit_bytes(settings.max_storage_gb, stored)


def would_exceed_deployment_storage(db, additional_bytes: int):
    """Whether adding `additional_bytes` would push the deployment past its storage limit
    (see deployment_storage_limit_bytes). Returns (exceeds: bool, used_bytes: int,
    cap_bytes: int). Shared by the HTTP upload paths (api_server) and the SFTP write path
    (sftp_server) so both honor the aggregate limit; each caller turns a True into its own
    error (HTTP 413 / SFTP failure).

    This counts STORED bytes only (the vaults' and those legal holds keep, deployment_storage_used)
    — declaring a vault size allocates against the owner's own account budget, never against the
    deployment, so a thousand empty vaults leave this number untouched.

    On its own this is a SUM read at one moment, so it is an early answer, not the guard: two
    files can both pass it where together they would not. The guard is the same check made again
    as each file's row is written, in turns (VaultService._claim_room)."""
    from app.core import storage_quota
    cap_bytes = deployment_storage_limit_bytes(db)
    if cap_bytes is None:
        return (False, 0, 0)
    used = deployment_storage_used(db)
    return (storage_quota.would_exceed_deployment(used, additional_bytes, cap_bytes), used, cap_bytes)


class FileServiceError(Exception):
    """Base exception for file service errors."""
    pass


class VaultNotFoundError(FileServiceError):
    """Raised when vault is not found. ``gone`` is what the answer names beside its sentence, as for
    DestinationGoneError."""
    gone = 'vault'


class FolderNotFoundError(FileServiceError):
    """Raised when folder is not found."""
    pass


class FileNotFoundError(FileServiceError):
    """Raised when file is not found."""
    pass


class PasswordRequiredError(FileServiceError):
    """Raised when password is required but not provided. ``vault_id``: the vault that asked for its own. ``reason``,
    ``hours``: why a receipt sent in its place, which was good once, is not any more (app/core/vault_receipts.py)."""

    def __init__(self, message="", vault_id=None, reason=None, hours=None):
        super().__init__(message)
        self.vault_id = vault_id
        self.reason = reason
        self.hours = hours


class InvalidPasswordError(FileServiceError):
    """Raised when provided password is invalid. ``vault_id``: the vault that refused its own."""

    def __init__(self, message="", vault_id=None):
        super().__init__(message)
        self.vault_id = vault_id


class RateLimitExceededError(FileServiceError):
    """Raised when too many vault access attempts."""
    pass


class FileTooLargeError(FileServiceError):
    """Raised when file exceeds size limit."""
    pass


class StorageLimitExceeded(FileTooLargeError):
    """No room for a file: storing it would pass the vault's size limit (``kind`` 'vault') or the
    deployment's storage limit (``kind`` 'deployment'), or a secure room's (``kind`` 'room'), or leave the storage
    volume less than the free
    space it keeps (``kind`` 'disk', app/core/free_space.py: ``used`` is then the free space and ``cap``
    the floor). ``used`` is what is stored and ``cap`` the limit, both in bytes. Raised by
    finalize_streaming_upload, which decides it under locks held until the file's row commits; the new
    file is removed before it is raised."""

    def __init__(self, message, *, kind, used, cap):
        super().__init__(message)
        self.kind = kind
        self.used = used
        self.cap = cap


class RenamedMeanwhileError(FileServiceError):
    """The file a move was to remove has another name now than the one its copy got (deletion_of_file, still_named)."""


class DestinationGoneError(FileServiceError):
    """The folder or the vault a file was being stored into, or the account it was being stored for,
    was deleted before the file's row was written. Nothing is stored: finalize_streaming_upload rolls
    back and removes the new file, and the routes answer 409. ``gone`` names it, one of _GONE's keys.
    ``said``: other words for it, of a copy or a move."""

    def __init__(self, gone: str, said: Optional[str] = None):
        super().__init__(said or _GONE[gone])
        self.gone = gone


class SourceChangedError(FileServiceError):
    """A folder was deleted, or something taken out of it, while it was being copied: the copy (``copy_id``) holds
    ``copied`` of the ``found`` files and folders it had when the copy began, and stays."""

    def __init__(self, copy_id, copied: int, found: int):
        super().__init__(f"The folder was changed or deleted while it was being copied. The copy holds {copied} of its "
                         f"{found} files and folders.")
        self.copy_id, self.copied, self.found = copy_id, copied, found


# What finalize_streaming_upload says when what the file was going into was deleted meanwhile.
_GONE = {
    'vault': "The vault this file was going into was deleted before the file was stored. "
             "Nothing has been stored.",
    'folder': "The folder this file was going into was deleted or moved before the file was stored. "
              "Nothing has been stored.",
    # The account a file's row names (files.uploaded_by, as modified_by): deleted while its own upload, or
    # an upload through a link it made, was finishing.
    'account': "The account this file was being stored for was deleted before the file was stored. "
               "Nothing has been stored.",
    # A foreign key the database did not name: the folder or the account, as far as finalize can tell.
    'either': "The folder this file was going into, or the account it was being stored for, was deleted "
              "before the file was stored. Nothing has been stored.",
    # What a copy stored, deleted before the copy was done with it.
    'copy': "The copy was deleted again as soon as it was stored.",
}
# What a move to another vault adds to any of them: the file is deleted from its own vault only while its copy stands.
_NOT_MOVED = "The file is still where it was."
# What a move within a vault says when the folder it was going to was deleted meanwhile.
_FOLDER_GONE = "The folder you chose was deleted meanwhile. Nothing was moved."


def said_when_its_vault_went(db, vault_id):
    """Decorates a step of an upload that writes the file, or its row, or reads either back: when it fails and the
    vault is no longer there, that is why, and it is refused as finalize refuses it (DestinationGoneError). A vault's
    deletion removes its directory while nothing holds the vault, and the file being written has no place to go to: the
    step then fails on a directory, a file or a row that is gone, wherever it stands, and the sender was told of an
    internal error."""
    def decorated(step):
        @functools.wraps(step)
        def run(*args, **kwargs):
            try:
                return step(*args, **kwargs)
            except DestinationGoneError:
                raise
            except Exception as failed:
                if vault_is_gone(db, vault_id):
                    raise DestinationGoneError('vault') from failed
                raise
        return run
    return decorated


def vault_is_gone(db, vault_id) -> bool:
    """Whether the vault was deleted, asked after a step failed: the failed transaction is rolled back first. False
    when that cannot be asked, so the failure is answered as the one it was."""
    try:
        db.rollback()
        return db.query(Vault.id).filter(Vault.id == vault_id).first() is None
    except Exception:  # noqa: BLE001 -- the database is out of reach, say
        return False


# PostgreSQL's code for an insert that names a row which does not exist.
_FOREIGN_KEY_VIOLATION = "23503"
_LOCK_WAIT_RAN_OUT = "55P03"         # lock_not_available


def _names_a_row_that_went(error) -> bool:
    """Whether a write failed because a row it names (its folder, its vault, its account) is not there any more, not
    because its name is taken."""
    return getattr(getattr(error, 'orig', None), 'pgcode', None) == _FOREIGN_KEY_VIOLATION


# A file name's longest form, as the name columns and most filesystems have it.
_NAME_MAX = 255
# Past this, what follows the last dot is not an extension but part of the name ("a." + 300 letters).
_EXTENSION_MAX = 24


def numbered_name(name: str, n: int) -> str:
    """``name (n).ext`` for a file whose name is taken: at most _NAME_MAX characters, with a stem that is
    never empty. The stem gives way first; an over-long "extension" counts as part of the stem, and when
    even the extension and the number would not fit, the extension goes. Pure: no database."""
    stem, ext = os.path.splitext(name)
    if not stem or len(ext) > _EXTENSION_MAX:
        stem, ext = name, ""
    tag = f" ({n})"
    room = _NAME_MAX - len(tag) - len(ext)
    if room < 1:
        ext = ""
        room = _NAME_MAX - len(tag)
    return f"{stem[:room].rstrip()}{tag}{ext}"


def _gone_by(error) -> str:
    """Which of _GONE a file insert that failed on a foreign key is, from the constraint PostgreSQL names
    (files_folder_id_fkey, files_uploaded_by_fkey and so on); 'either' when it names none of them."""
    diag = getattr(getattr(error, 'orig', None), 'diag', None)
    name = str(getattr(diag, 'constraint_name', None) or '')
    if 'folder_id' in name:
        return 'folder'
    if 'uploaded_by' in name or 'modified_by' in name:
        return 'account'
    if 'vault_id' in name:
        return 'vault'
    return 'either'

# What a copy, a move to another vault or a folder copy answers when the destination has no room.
_COPY_REFUSALS = {
    'vault': "The copy would exceed the destination vault's size limit",
    'deployment': "The destination is out of storage",
}


def _room_refusal(short) -> "StorageLimitExceeded":
    """The refusal of a file a secure room has no space for; ``short`` as app/core/rooms.py storage_short gives it."""
    from app.core import rooms
    used, limit = short
    return StorageLimitExceeded(rooms.storage_text(limit), kind='room', used=used, cap=limit)


def _refuse_when_full(error) -> None:
    """Raise the refusal of a file whose writing met a full disk; nothing for any other ``error``."""
    from app.core import free_space
    if free_space.is_full(error):
        raise StorageLimitExceeded(free_space.FULL_TEXT, kind='disk', used=0, cap=0) from error


def _disk_refusal(room) -> "StorageLimitExceeded":
    """The refusal of a file that would leave the storage volume less than the free space it keeps
    (app/core/free_space.py): ``used`` is the free space, ``cap`` the floor."""
    from app.core import free_space
    return StorageLimitExceeded(free_space.refusal_text(room), kind='disk', used=room.free, cap=room.floor)


# The transaction-level advisory lock that takes the deployment's stored total in turns
# (VaultService.take_storage_turn). Stable and arbitrary, distinct from every other advisory lock class.
STORAGE_TURN = (0x7362, 1)
# In a session's info: the transaction that decided its turn, and the deployment's storage limit it read.
STORAGE_TURN_TAKEN = "storage_turn"
# In a session's info: the transaction that took a vault owner's turn, the owner's id, and (owner, limits).
OWNER_TURN_TAKEN = "owner_storage_turn"
# How long a finish waits for its turn, and for its vault's row, at most (VaultService._waiting_longer).
STORAGE_TURN_WAIT_SECONDS = 30


class DuplicateNameError(FileServiceError):
    """Raised when a name uniqueness constraint rejects an insert — i.e. another row with
    the same (vault, folder, name_bi) already exists. In normal operation the replace-on-
    clash path deletes the prior row first; this surfaces only on a lost concurrent race
    (or a folder-create clash) and the API layer maps it to HTTP 409."""
    pass


class NameTakenError(DuplicateNameError):
    """The write said which files it may replace, and another one has the name. Nothing was stored and nothing removed.
    ``standing``: the ids of the files that have it, read under the lock under which it was refused."""

    def __init__(self, standing):
        super().__init__("Another file with that name is in this folder now. Nothing was stored.")
        self.standing = list(standing)


def _files(n: int) -> str:
    return f"{n} file" if n == 1 else f"{n} files"


class FolderDeletion(NamedTuple):
    """What VaultService.delete_folder_tree did: how many files it deleted, how many are still in
    the folder, and whether the folder went -- which it does only when no file is left in it.
    ``refused``: it stopped part way because the caller may no longer do this. ``by_another``: the folder is gone, and
    another request deleted it."""
    deleted: int
    left: int
    folder_deleted: bool
    refused: bool = False
    by_another: bool = False

    def refusal(self) -> str:
        """What to tell the person whose folder was kept."""
        if self.left:
            done = ("Nothing was deleted." if not self.deleted else
                    f"{_files(self.deleted)} {'was' if self.deleted == 1 else 'were'} deleted.")
            return f"The folder was kept: {_files(self.left)} in it could not be removed. {done}"
        if self.deleted:
            return (f"The {_files(self.deleted)} in the folder {'was' if self.deleted == 1 else 'were'} "
                    "deleted, but the folder itself could not be. Try again.")
        return "The folder could not be deleted. Try again."


def is_refundable_serve_failure(exc) -> bool:
    """Does `exc` mean the server FAILED TO SERVE a file it should have been able to — such that a
    share download burned against it must be RETURNED?

    True for a server-side integrity failure on stored bytes: a rejected at-rest walk or a record
    that will not authenticate (``FileServiceError``/``EncryptionError``) and a whole-file checksum
    mismatch (``ChecksumMismatch``). A client cannot induce any of these, which is exactly why
    returning the burn cannot be used to uncap a capped share.

    False — deliberately, and each for its own reason — for four things that ARE (or subclass) the
    above but must never refund here:

    - ``ObjectChangedDuringRead`` — a delete or same-name replacement while the read is open. It
      subclasses ``EncryptionError`` (so it would slip through a bare isinstance), but it is a race a
      party with vault write access can trigger on demand; refunding it would turn the download cap
      into a counter an attacker holds down at will.
    - ``InvalidPasswordError`` / ``PasswordRequiredError`` — client/auth failures (they subclass
      ``FileServiceError``). The client caused them, so the burn stays spent.
    - ``FileNotFoundError`` — a missing blob is refunded, but on its own dedicated 404 path, not
      here; classifying it as a generic serve failure would double-count it.

    Self-contained (it does not rely on the caller having peeled these off first), so it is safe to
    reuse and can be unit-tested directly."""
    from app.core.security import EncryptionError, ObjectChangedDuringRead
    from app.services.download_stream import ChecksumMismatch
    if isinstance(exc, (ObjectChangedDuringRead, InvalidPasswordError,
                        PasswordRequiredError, FileNotFoundError)):
        return False
    return isinstance(exc, (FileServiceError, ChecksumMismatch, EncryptionError))


# "Leave this setting as it is", for set_file_expiry: None already means "expiry off".
_UNCHANGED = object()
FILE_EXPIRY_UNITS = ('minutes', 'hours', 'days')


def calculate_file_expiration(vault) -> Optional[datetime]:
    """Calculate file expiration datetime based on vault's expiration policy.
    
    Args:
        vault: Vault object with expire_files_after_days and expire_files_unit fields
        
    Returns:
        datetime: Expiration timestamp, or None if no expiration policy. Naive UTC, the form the
        column stores: an aware value would be converted through the database session's time
        zone on the way in (see app/core/file_expiry.py).
    """
    if file_expiry.expiry_is_off(vault.expire_files_after_days):
        return None
    
    now = file_expiry.utc_now()
    unit = vault.expire_files_unit or 'days'
    # A value longer than 100 years, which an earlier version stored unchecked, counts as 100 years:
    # a deadline far enough out does not fit a date, and failing here fails every upload.
    value = min(vault.expire_files_after_days, file_expiry.max_expiry(unit))

    if unit == 'minutes':
        return now + timedelta(minutes=value)
    elif unit == 'hours':
        return now + timedelta(hours=value)
    else:  # 'days' or any other value defaults to days
        return now + timedelta(days=value)


def folder_ancestry(db: Session, vault_id, folder_id) -> List[str]:
    """Folder-id chain from `folder_id` up to the vault root, INCLUSIVE:
    ``[str(folder_id), str(parent), ..., str(root)]``; ``[]`` when folder_id is None (vault root).
    Every hop is filtered by `vault_id` (a cross-vault folder stops the walk), and a visited-set
    guards against a cycle. Feeds the ID-based scope check (app/core/id_scope) and the delegation
    clamp; because it uses IDs, not names, it works for zero-knowledge vaults too."""
    chain: List[str] = []
    seen = set()
    cur = folder_id
    while cur is not None:
        cur_s = str(cur)
        if cur_s in seen:
            break  # cycle guard (defensive; the tree should never contain one)
        seen.add(cur_s)
        row = db.query(Folder.id, Folder.parent_folder_id).filter(
            Folder.id == cur, Folder.vault_id == vault_id).first()
        if row is None:
            break  # unknown / cross-vault folder -> stop (the caller fails closed)
        chain.append(str(row[0]))
        cur = row[1]
    return chain


def id_ancestry(db: Session, vault_id, obj_id) -> List[str]:
    """``[str(obj_id)] + containing-folder chain`` for a FILE or FOLDER id in `vault_id` -- what the
    delegation clamp (id_scope.intersect_id_scope) needs to test whether a child id falls within a
    parent folder. An unknown/cross-vault id resolves to just ``[str(obj_id)]`` (so it can only match
    a parent that granted exactly that id, never a broader parent folder -- fail closed)."""
    oid = str(obj_id)
    f = db.query(File.folder_id).filter(File.id == obj_id, File.vault_id == vault_id).first()
    if f is not None:
        return [oid] + folder_ancestry(db, vault_id, f[0])
    d = db.query(Folder.parent_folder_id).filter(Folder.id == obj_id, Folder.vault_id == vault_id).first()
    if d is not None:
        return [oid] + folder_ancestry(db, vault_id, d[0])
    return [oid]


# --- Per-file/folder scope enforcement wrappers ------------------------------------------------
# These are the ONLY way REST/SFTP surfaces should check a per-file/folder ID scope: they resolve
# the target within the vault and compute its folder ancestry INTERNALLY, so no call site ever
# hand-rolls (and risks mis-computing) the ancestry. Each gates on temp_scope.scope_ids(), which
# returns the effective id-scope for EITHER a temp credential OR a share recipient (None = a
# non-scoped principal or a whole-vault grant -> no-op). They raise PermissionDeniedError (handlers
# map it to 403; the SFTP layer catches it) for anything outside the scope -- failing CLOSED on an
# unresolved target.

def require_file_scope(db, user, vault_id, file_id) -> None:
    """A scoped principal (temp credential OR share recipient) may act on file `file_id` only if it
    (or a containing folder) is in its ID scope. Fails closed if the file doesn't exist in this vault."""
    from app.core.temp_scope import scope_ids, require_scope
    if scope_ids(user, vault_id) is None:
        return
    f = db.query(File.id, File.folder_id).filter(
        File.id == file_id, File.vault_id == vault_id).first()
    if f is None:
        raise PermissionDeniedError("Scope does not permit this file")
    require_scope(user, vault_id, f[0], folder_ancestry(db, vault_id, f[1]))


def require_download_scope(db, user, vault_id, file_id) -> None:
    """A SHARE recipient may DOWNLOAD file `file_id` only if it (or a containing folder) is in their
    DOWNLOADABLE scope. A view-only share grants VISIBILITY (require_file_scope passes) but NOT
    download — such a file lists fine yet is denied here. No-op for a non-share principal or a
    downloadable whole-vault share (download_scope_ids is None). Fails closed on an unknown file."""
    from app.core.temp_scope import download_scope_ids
    from app.core.id_scope import id_in_scope
    scope = download_scope_ids(user, vault_id)
    if scope is None:
        return
    f = db.query(File.id, File.folder_id).filter(
        File.id == file_id, File.vault_id == vault_id).first()
    if f is None:
        raise PermissionDeniedError("Scope does not permit downloading this file")
    if not id_in_scope(scope, str(f[0]), folder_ancestry(db, vault_id, f[1])):
        raise PermissionDeniedError("This share is view-only; downloading is not permitted.")


# Said to the recipient of a view-only share that does not let its recipients view files: one made under a tag
# that does not allow it, one whose maker was told names and sizes, and every share made before that choice
# existed (its maker was told a view-only recipient cannot open the files).
PREVIEW_NOT_SHARED = ("This share shows names and sizes only; ask the person who shared it to share it again "
                      "if you need to view the files.")


def require_preview_scope(db, user, vault_id, file_id) -> None:
    """A SHARE recipient may VIEW file `file_id` in the browser only if it (or a containing folder) is in
    their PREVIEWABLE scope: a claim that allows downloads, or a view-only claim whose share lets view-only
    recipients view files. No-op for a non-share principal or a previewable whole-vault share. Fails closed on
    an unknown file."""
    from app.core.temp_scope import preview_scope_ids
    from app.core.id_scope import id_in_scope
    scope = preview_scope_ids(user, vault_id)
    if scope is None:
        return
    f = db.query(File.id, File.folder_id).filter(
        File.id == file_id, File.vault_id == vault_id).first()
    if f is None:
        raise PermissionDeniedError("Scope does not permit viewing this file")
    if not id_in_scope(scope, str(f[0]), folder_ancestry(db, vault_id, f[1])):
        raise PermissionDeniedError(PREVIEW_NOT_SHARED)


def require_folder_scope(db, user, vault_id, folder_id) -> None:
    """A scoped principal (temp credential OR share recipient) may act ON, or write INTO, folder
    `folder_id` only if it (or an ancestor) is in its ID scope. `folder_id` None = the vault ROOT,
    which no file/folder id-scope covers, so it is denied for a scoped principal. Fails closed on an
    unknown/cross-vault folder, in the words said of one outside the scope. A route asks this before
    it looks the folder up itself, whose answer to a missing one is another."""
    from app.core.temp_scope import OUT_OF_SCOPE, scope_ids, require_scope
    if scope_ids(user, vault_id) is None:
        return
    if folder_id is None or str(folder_id) == "":
        raise PermissionDeniedError("Scope does not permit the vault root")
    try:
        folder_id = uuid.UUID(str(folder_id))  # callers may pass a str (upload/create) or a UUID
    except (ValueError, AttributeError, TypeError):
        raise PermissionDeniedError(OUT_OF_SCOPE)
    d = db.query(Folder.id, Folder.parent_folder_id).filter(
        Folder.id == folder_id, Folder.vault_id == vault_id).first()
    if d is None:
        raise PermissionDeniedError(OUT_OF_SCOPE)
    require_scope(user, vault_id, d[0], folder_ancestry(db, vault_id, d[1]))


def require_item_scope(db, user, vault_id, item_id) -> None:
    """`item_id` may identify a FILE or a FOLDER (e.g. the rename endpoint is id-polymorphic --
    it renames whichever the id resolves to). Enforce the scope on whichever it is; fail closed if
    it is neither, in the words said of one outside the scope. No-op for a non-scoped principal or a
    whole-vault grant (temp credential OR share)."""
    from app.core.temp_scope import OUT_OF_SCOPE, scope_ids, require_scope
    if scope_ids(user, vault_id) is None:
        return
    f = db.query(File.id, File.folder_id).filter(
        File.id == item_id, File.vault_id == vault_id).first()
    if f is not None:
        require_scope(user, vault_id, f[0], folder_ancestry(db, vault_id, f[1]))
        return
    d = db.query(Folder.id, Folder.parent_folder_id).filter(
        Folder.id == item_id, Folder.vault_id == vault_id).first()
    if d is not None:
        require_scope(user, vault_id, d[0], folder_ancestry(db, vault_id, d[1]))
        return
    raise PermissionDeniedError(OUT_OF_SCOPE)


def _scope_nav_folder_ids(db, vault_id, scope) -> set:
    """The set of folder ids on the PATH to any scoped item (each scope folder's ancestry + each
    scope file's containing-folder ancestry). These are shown as bare navigable nodes so the holder
    can descend to its subtree, but they are NOT themselves in scope (no read/write on them).
    What folder_ancestry gives for each of them, asked level by level for all at once: a person may have hundreds of
    shares, and a long listing asks this for each of its parts."""
    nav = set()
    level = scope.get('folders') or []
    for some in _in_lots(scope.get('files') or []):
        level = [*level, *(folder for folder, in db.query(File.folder_id).filter(
            File.vault_id == vault_id, File.id.in_(some), File.folder_id.isnot(None)).distinct())]
    while level:                                         # a folder is asked for once, so a cycle ends too
        above = set()
        for some in _in_lots(level):
            for one, parent in db.query(Folder.id, Folder.parent_folder_id).filter(
                    Folder.vault_id == vault_id, Folder.id.in_(some)):
                nav.add(str(one))
                above.add(parent)
        level = [one for one in above if one is not None and str(one) not in nav]
    return nav


def _as_ids(ids) -> set:
    """``ids``, as text or not, as the database's ids are; what is none is left out, as id_in_scope leaves it out."""
    from app.core.id_scope import _valid_id
    return {uuid.UUID(one) for one in map(_valid_id, ids) if one}


def _in_lots(ids, size=1000):
    """``ids`` in lists of at most ``size``, each once."""
    ids = list(_as_ids(ids))
    return [ids[at:at + size] for at in range(0, len(ids), size)]


def folder_is_navigable(db, user, vault_id, folder_id) -> bool:
    """Whether a scoped credential may SEE/traverse `folder_id` as a container (for stat/list/`cd`):
    it is IN scope (itself or an ancestor is a scope folder), OR it is an ANCESTOR of an in-scope
    item (on the path down to the scope). True (no restriction) for a non-scoped principal, a
    whole-vault grant, or the vault ROOT (folder_id None). This is WEAKER than require_folder_scope
    (which gates writes/deletes ON/INTO a folder) — it must NOT be used to authorize mutation.
    Honors a temp-credential OR a share-claim scope (via scope_ids)."""
    from app.core.temp_scope import scope_ids
    from app.core.id_scope import id_in_scope
    scope = scope_ids(user, vault_id)
    if scope is None or folder_id is None:
        return True
    fid = str(folder_id)
    if id_in_scope(scope, fid, folder_ancestry(db, vault_id, folder_id)):
        return True
    return fid in _scope_nav_folder_ids(db, vault_id, scope)


def filter_listing_for_scope(db, user, vault_id, folder_id, folders, files):
    """Filter a folder listing to what a path-scoped principal (temp credential OR share recipient)
    may SEE: files/folders in its scope, PLUS the ancestor folders needed to NAVIGATE down toward a
    scoped item. Returns (folders, files) unchanged for a non-scoped principal or a whole-vault
    grant. This is the anti-enumeration defense -- out-of-scope names/sizes/counts are never emitted.
    `folders` and `files` are the child rows of `folder_id` (None = vault root); each child's
    containing folder is `folder_id`, so they share its ancestry."""
    from app.core.temp_scope import scope_ids
    from app.core.id_scope import id_in_scope
    scope = scope_ids(user, vault_id)
    if scope is None:
        return folders, files
    base_anc = folder_ancestry(db, vault_id, folder_id)  # ancestry of the folder being listed
    # Every folder on the path to any scoped item is navigable (shown so the user can descend).
    nav = _scope_nav_folder_ids(db, vault_id, scope)
    vis_folders = [f for f in folders
                   if id_in_scope(scope, str(f.id), base_anc) or str(f.id) in nav]
    vis_files = [x for x in files if id_in_scope(scope, str(x.id), base_anc)]
    return vis_folders, vis_files


def named_in_listing(db, user, vault_id, folder_id):
    """The ids of the files and folders of which filter_listing_for_scope can let any through in the folder
    ``folder_id``, where ``user`` sees only some by name there: those of their scope and the folders on the way to
    them. None where all that is in the folder is theirs to see. A long listing asks for no other rows."""
    from app.core.temp_scope import scope_ids
    scope = scope_ids(user, vault_id)
    if scope is None or set(scope.get('folders') or ()) & set(folder_ancestry(db, vault_id, folder_id)):
        return None
    return _as_ids([*(scope.get('files') or ()), *(scope.get('folders') or ()),
                    *_scope_nav_folder_ids(db, vault_id, scope)])


def made_way(ids) -> dict:
    """What the activity log's row of a stored or renamed file says of the files that made way for it, by their ``ids``;
    nothing when none did. No name: it was the new file's own."""
    return {'replaced': ', '.join(ids)} if ids else {}


class VaultService:
    """Service for vault operations."""
    
    def __init__(self, db: Session, permission_service: PermissionService):
        self.db = db
        self.permission_service = permission_service
        self.storage_path = Path(settings.file_storage_path)
        durable_write.make_directories(self.storage_path)
        
        # Initialize encrypted file storage handler
        self.encrypted_storage = EncryptedFileStorage(self.storage_path)
    
    def create_vault(
        self,
        name: Optional[str],
        owner: Optional[User],
        description: Optional[str] = None,
        password: Optional[str] = None,
        expire_files_after_days: Optional[int] = None,
        vault_type: str = 'standard',
        size_limit: Optional[int] = None,
        vault_id: Optional[uuid.UUID] = None,
        enc_name: Optional[str] = None,
        enc_description: Optional[str] = None,
        name_key_version: Optional[int] = None,
        recheck=None,
        with_vault=None,
        room_id: Optional[uuid.UUID] = None,
        channel_id: Optional[uuid.UUID] = None,
    ) -> Vault:
        """
        Create a new vault.

        Args:
            name: Vault name
            owner: Owner user
            description: Optional description
            password: Optional vault password
            expire_files_after_days: Optional file expiration policy, in days; at most 100 years
                (ValueError otherwise)
            vault_id: Optionally the id to create the vault under, chosen by the caller.
                A zero-knowledge client needs the id BEFORE it locks the vault key, because
                the newer lock format stamps the key with the vault it belongs to and the
                key is sent in this same request. Absent, the server assigns one as before.
            recheck: Called in the insert's transaction just before the vault is added, and
                raising to refuse it: the owner's vault count and allocation budget, asked again
                under the owner's turn (app/core/account_limits.py), so two creates at once cannot
                both pass them.
            with_vault: Called with the vault once it is added, in the same transaction, before
                the commit: the owner's storage grant, so the next create in the owner's turn
                counts it.

        Returns:
            Created Vault object
        """
        from app.core.vault_key_utils import generate_vault_key, encrypt_vault_key
        from app.core.config import settings
        import json

        # A vault has an owner, or is a secure room's (room_id; app/core/rooms.py), and then has none, Standard.
        if (owner is None) == (room_id is None) or (room_id is not None and (vault_type != 'standard' or password)):
            raise ValueError("a vault has an owner, or is a room's Standard vault without a password")
        if channel_id is not None and room_id is None:
            raise ValueError("a channel's vault is a room's")
        # A new vault counts its file expiry in days (the column's default unit).
        file_expiry.check_not_too_long(expire_files_after_days, 'days')

        # Hash password if provided
        password_hash = hash_password(password) if password else None
        
        # ✅ NEW: Generate unique vault encryption key
        vault_key = generate_vault_key()
        
        # ✅ NEW: Encrypt vault key (with password or master key)
        master_key = settings.encryption_key.encode()
        encrypted_key_data = encrypt_vault_key(
            vault_key,
            password=password,
            master_key=master_key
        )
        
        # Belt and braces against the endpoint's own check: the id must not already belong to
        # a vault. Two vaults sharing an id would let a key locked for one be opened as the
        # other, which is the single property choosing your own id could otherwise cost.
        # A retired vault id is the most valuable one to refuse. The server never generates a
        # zero-knowledge vault's key -- it stores a wrap the browser supplies -- so anyone still
        # holding an old key could otherwise recreate the vault under its own id, re-supply that
        # same wrap, and read whatever survived the delete.
        if vault_id is not None and (
                self.db.query(Vault.id).filter(Vault.id == vault_id).first()
                or self._id_is_spent(vault_id)):
            raise ValueError("vault id already in use")

        vault = Vault(
            id=vault_id or uuid.uuid4(),
            name=name,
            description=description,
            owner_id=owner.id if owner is not None else None,
            room_id=room_id,
            channel_id=channel_id,
            password_hash=password_hash,
            type=vault_type,
            expire_files_after_days=expire_files_after_days,
            # ✅ NEW: Store encrypted vault key
            encrypted_vault_key=encrypted_key_data['encrypted_key'],
            key_salt=encrypted_key_data['salt'],
            key_version=encrypted_key_data['version'],
            key_encryption_metadata=json.dumps({
                'method': encrypted_key_data['method'],
                'iterations': encrypted_key_data['iterations']
            })
        )
        # Per-vault size cap. When unset, the model column default applies (new rows only). A secure room's vault has
        # none of its own: the room's limit holds for all its vaults together (app/core/rooms.py, storage_limit).
        if size_limit is not None:
            vault.size_limit = size_limit
        elif room_id is not None:
            from sqlalchemy import null
            vault.size_limit = null()           # None would write the column's default

        # Seal the name at rest (Standard vaults). The id is already assigned above, so the
        # per-vault cipher key is available; the refresh() below restores the plaintext in-memory.
        # For a ZK vault these are no-op seals (name keeps its non-secret label, the description is
        # sealed in the browser below); for a Standard vault they move the plaintext into enc_name /
        # enc_description and NULL the plaintext columns. The refresh() below restores both in-memory.
        _seal_vault_name(vault, name)
        _seal_vault_description(vault, description)
        # Zero-knowledge: store the browser-sealed name/description verbatim -- the server cannot read
        # them. `name` already holds the non-secret label (set above); the load event skips these
        # ZK-marked blobs, so `name`/`description` stay as the label/NULL for a ZK vault. Gated on the
        # ZK type so a caller can NEVER overwrite the SERVER seal a Standard vault just wrote above
        # (its enc_name/enc_description come from _seal_vault_name/_seal_vault_description, not a param).
        if enc_name is not None and getattr(vault, 'type', 'standard') != 'standard':
            vault.enc_name = enc_name
        if enc_description is not None and getattr(vault, 'type', 'standard') != 'standard':
            vault.enc_description = enc_description
        # The DEK epoch the browser sealed enc_name/enc_description under (ZK). retire-version counts
        # it so the name's epoch is never dropped. Absent => NULL (read defaults to epoch 1).
        if name_key_version is not None:
            vault.name_key_version = name_key_version

        if recheck is not None:
            recheck()
        self.db.add(vault)
        if with_vault is not None:
            self.db.flush()
            with_vault(vault)
        self.db.commit()
        self.db.refresh(vault)
        
        # Create vault directory. Synced into the storage root, like every directory a stored file
        # sits under (see durable_write).
        vault_dir = self._get_vault_path(vault.id)
        durable_write.make_directories(vault_dir)
        
        return vault
    
    def _redeem_temp_passcode(self, user, vault, passcode, wrong, again) -> bool:
        """Redeem a temp-credential passcode as an alternative to the real vault password on a
        password-protected STANDARD vault. Returns True when a valid passcode was redeemed; False when
        no passcode applies (caller falls through to the real-password path). Raises InvalidPasswordError
        (``wrong(passcode, its hash)`` checks it and counts a wrong/absent-verifier one) when a passcode
        was supplied but is wrong, expired, or used up. ``again(why)`` counts a refusal that says nothing of
        the passcode given, for the audit log alone. The passcode is a second server-side access
        gate — it does NOT re-encrypt content; caps/scope are still enforced independently."""
        if not passcode:
            return False
        if not getattr(user, "_is_temp_session", False) or not getattr(user, "_temp_cred_id", None):
            return False  # only a temp session redeems a passcode; others use the real password

        _cred_id = getattr(user, "_temp_cred_id", None)

        def _fail(reason, message, times=None):
            # Record the failed redemption (short reason code, NEVER the attempted passcode) and raise.
            # Auditing must never itself break redemption, so it is best-effort. The same wrong passcode
            # again (its ``times``-th refusal), and any at all while this credential's passcode is off, expired
            # or used up, is recorded now and then, with that count: a program left running cannot fill the log.
            from app.core import vault_attempt_throttle
            try:
                from app.services.audit_logger import AuditLogger
                if times is None:
                    times = again(f"{_cred_id}:{reason}")
                if vault_attempt_throttle.worth_a_row(times):
                    AuditLogger(self.db).log_temp_passcode_failed(user, vault.id, _cred_id, reason, times=times)
            except Exception:
                pass
            raise InvalidPasswordError(message)

        # Master kill-switch: if the feature is turned OFF, outstanding passcodes stop working (defense
        # in depth — an admin can disable redemption org-wide, e.g. on a suspected passcode leak).
        from app.core import settings_store, temp_passcode_policy
        from app.core.models import TempCredentialVaultAccess
        if not temp_passcode_policy.passcodes_enabled(settings_store.global_settings(self.db)):
            _fail("disabled", "Temporary vault passcodes are disabled")
        grant = self.db.query(TempCredentialVaultAccess).filter(
            TempCredentialVaultAccess.temp_credential_id == user._temp_cred_id,
            TempCredentialVaultAccess.vault_id == vault.id,
        ).first()
        if grant is None or not grant.passcode_hash:
            _fail("no_passcode", "Invalid vault passcode", wrong(passcode, None))
        # Expiry (stored naive-UTC or tz-aware).
        exp = grant.passcode_expires_at
        if exp is not None:
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) >= exp:
                _fail("expired", "This vault passcode has expired")
        # Use cap (one-time = max_uses 1; NULL = multi-use).
        if grant.passcode_max_uses is not None and (grant.passcode_use_count or 0) >= grant.passcode_max_uses:
            _fail("used_up", "This vault passcode has already been used")
        times = wrong(passcode, grant.passcode_hash)
        if times:
            _fail("wrong", "Invalid vault passcode", times)
        # Success: count the use. For a capped passcode do an ATOMIC conditional increment so two
        # concurrent redemptions can't both burn a one-time passcode (row-count guards the race).
        if grant.passcode_max_uses is not None:
            updated = self.db.query(TempCredentialVaultAccess).filter(
                TempCredentialVaultAccess.id == grant.id,
                TempCredentialVaultAccess.passcode_use_count < grant.passcode_max_uses,
            ).update(
                {TempCredentialVaultAccess.passcode_use_count: TempCredentialVaultAccess.passcode_use_count + 1},
                synchronize_session=False)
            self.db.commit()
            if not updated:
                _fail("used_up", "This vault passcode has already been used")
        else:
            # Multi-use (no cap): still count uses for audit, atomically so a concurrent redemption
            # can't lose a count.
            self.db.query(TempCredentialVaultAccess).filter(
                TempCredentialVaultAccess.id == grant.id).update(
                {TempCredentialVaultAccess.passcode_use_count: TempCredentialVaultAccess.passcode_use_count + 1},
                synchronize_session=False)
            self.db.commit()
        # Success: record the redemption (best-effort — never let auditing break a valid redemption).
        try:
            from app.services.audit_logger import AuditLogger
            AuditLogger(self.db).log_temp_passcode_used(user, vault.id, _cred_id)
        except Exception:
            pass
        return True

    def get_vault(
        self,
        vault_id: uuid.UUID,
        user: User,
        vault_password: Optional[str] = None,
        require_password: bool = False,
        allow_share: bool = False,
        receipt: Optional[str] = None,
    ) -> Vault:
        """
        Get a vault with access verification.

        Args:
            vault_id: Vault UUID
            user: User requesting access
            vault_password: Optional vault password
            require_password: If True, validates password even for metadata access.
                            If False, password only validated when provided.
            allow_share: When True (opt-in ONLY at the recipient READ endpoints), a
                caller with no owner/member/group access may be granted read-only
                access by an active whole-vault share claim. Defaults False, so SFTP
                and every write/delete caller never opens a vault via a share claim.
                A password-protected vault is still refused for a share grant (the
                permission layer declines it, and the password gate below blocks file
                access without the real password / a temp passcode).
            receipt: An open receipt the vault's password gave (app/core/vault_receipts.py), in the password's place.
                Handed on only by the routes for which one is enough: never where the password itself is asked for
                (deleting the vault, changing its password).

        Returns:
            Vault object

        Raises:
            VaultNotFoundError: If vault not found
            PermissionDeniedError: If user lacks access
            PasswordRequiredError: If password required but not provided (when require_password=True)
            InvalidPasswordError: If provided password is invalid
        """
        vault = self.db.query(Vault).filter(Vault.id == vault_id).first()

        if not vault:
            raise VaultNotFoundError(VAULT_NOT_FOUND)

        # Check permissions
        self.permission_service.require_vault_permission(
            user, vault_id, VaultPermissionEnum.READ, allow_share=allow_share
        )

        # Least-privilege gate: a scoped temp credential may only reach vaults in
        # its scope. No-op for normal users / legacy creds. Covers web AND SFTP
        # because every per-vault operation funnels through get_vault().
        from app.core.temp_scope import enforce_vault
        enforce_vault(user, vault_id)

        # Share-claim subtree scoping: when this is a recipient READ path (allow_share), stamp the
        # caller's per-vault share scope so the id-scope wrappers (listing filter + per-file gate)
        # restrict a file/folder share to its subtree. share-ONLY (never downgrades an owner/member
        # who also holds a claim); a whole-vault share stamps no id restriction. NOT reached over
        # SFTP (allow_share is False there), so a share confers no subtree access over SFTP.
        if allow_share:
            self.permission_service.stamp_share_scope(user, vault)

        # A receipt of this sign-in stands for the password it was given for: nothing is hashed, and it opens the vault
        # also while the wrong attempts are used up, as it cannot be guessed. One that is no good is not a wrong
        # attempt; alone it is refused, and with a password beside it the password decides.
        opened = False
        if vault.password_hash and receipt:
            from app.core import vault_receipts
            looked = vault_receipts.look(receipt, vault_receipts.OPEN, sign_in=getattr(user, "_sign_in_id", None),
                                         vault_id=vault.id, user_id=user.id, password_hash=vault.password_hash)
            opened = looked.good
            if not opened and not vault_password and not current_vault_passcode():
                raise PasswordRequiredError("Vault password is required", vault_id, looked.reason, looked.hours)

        # Password / passcode gate for a password-protected vault. On file access (require_password) a
        # real password OR a temp-credential passcode is required; on a metadata read a supplied
        # password is soft-verified. BOTH checks share the same inline, failure-only, fixed-window rate
        # counter so neither is an unthrottled brute-force surface (the soft-verify path used to be
        # un-throttled). Skipped entirely for a metadata read with no password supplied.
        if vault.password_hash and not opened and (require_password or vault_password):
            rate_key = f"rate_limit:vault:{vault_id}:{user.id}"
            from app.core import rate_limit_settings
            from app.core import vault_attempt_throttle
            # Different limits for administrators (usually higher); resolved through the rate-limit
            # registry so an admin override applies (bounded + fail-safe to the deployment default).
            limit = rate_limit_settings.vault_attempts_limit(user)
            window = rate_limit_settings.effective("rate_limit_vault_window_seconds")
            # Shared fail-closed counter: Redis while healthy, the durable DB fallback during a Redis
            # outage — never a skip, which would leave vault-password guessing unthrottled.
            if vault_attempt_throttle.over_limit(rate_key, limit, window):
                raise RateLimitExceededError("Too many vault access attempts. Please try again later.")

            def _wrong(supplied, stored):
                # 0 for the right one. One failed attempt on the inline, failure-only, fixed-window counter (shared by the
                # real-password and passcode checks so neither is an unthrottled bypass of the other).
                # The bucket is keyed by (vault, account); a temp session runs AS the owning account, so
                # a temp holder's wrong-passcode guesses share the owner's bucket — an intentional
                # trade-off (a separate bucket would grant an attacker 2x total guesses). The same wrong one
                # again counts nothing. Returns how many times this one was refused.
                return vault_attempt_throttle.wrong_password(rate_key, window, supplied, stored)

            def _again(why):
                # Never one of the wrong attempts: a passcode that has expired must not lock the vault's owner out.
                return vault_attempt_throttle.refused_times(f"{rate_key}:{why}", window)

            if require_password:
                # A temp-credential passcode opens the vault in place of the real vault password. When a
                # passcode is supplied (X-Vault-Passcode, via the request contextvar) it must be valid;
                # otherwise fall through to the real-password check.
                if not self._redeem_temp_passcode(user, vault, current_vault_passcode(), _wrong, _again):
                    if not vault_password:
                        raise PasswordRequiredError("Vault password is required", vault_id)
                    if _wrong(vault_password, vault.password_hash):
                        raise InvalidPasswordError("Invalid vault password", vault_id)
            elif vault_password:
                # Soft-verify: a password supplied on a metadata read — verify it and rate-limit
                # failures (no passcode path here; the passcode is a file-access gate).
                if _wrong(vault_password, vault.password_hash):
                    raise InvalidPasswordError("Invalid vault password", vault_id)

        # Ends the transaction. That the vault was opened is written nowhere here; the audit log has what was done.
        self.db.commit()

        return vault
    
    def list_vaults(
        self,
        user: User,
        include_stats: bool = False
    ) -> List[Vault]:
        """
        List vaults accessible to user.
        
        Args:
            user: User object
            include_stats: Whether to include statistics
            
        Returns:
            List of Vault objects
        """
        return self.listed_vaults(user).all()

    def listed_vaults(self, user: User):
        """The query of the vaults ``list_vaults`` answers, the oldest first: those the user owns, is a member of or
        reaches through a group. Its order is the same each time, which a list answered by its ETag needs."""
        from app.core.models import vault_group_access, vault_members, user_groups
        from app.core.temp_scope import is_scoped
        from sqlalchemy import select, union_all

        by_group = Vault.__table__.alias("by_group")
        # Three questions that each go by an index, and not one with "or", which looks at every vault there is.
        reached = union_all(
            select(Vault.__table__.c.id).where(Vault.__table__.c.owner_id == user.id),
            select(vault_members.c.vault_id).where(vault_members.c.user_id == user.id),
            # Zero-knowledge vaults are never reachable via a group (the grant
            # endpoint blocks it — a group has no wrapped DEK). Exclude any stale
            # group row defensively so a ZK vault the user can't open or decrypt
            # never surfaces in their list. Owned/member ZK vaults are unaffected.
            select(by_group.c.id).join(
                vault_group_access, vault_group_access.c.vault_id == by_group.c.id
            ).join(user_groups, user_groups.c.group_id == vault_group_access.c.group_id).where(
                user_groups.c.user_id == user.id, by_group.c.type != 'zero_knowledge'),
        ).subquery("reached")
        listed = self.db.query(Vault).filter(Vault.id.in_(select(reached)))

        # Scoped temp credential in 'selected' mode: restrict to its granted set
        # (intersection enforces "restrict, never expand"). 'all' / legacy: no-op.
        if is_scoped(user) and getattr(user, '_temp_vault_mode', 'selected') == 'selected':
            granted = (getattr(user, '_temp_vault_caps', {}) or {}).keys()
            listed = listed.filter(Vault.id.in_([uuid.UUID(str(one)) for one in granted]))

        return listed.order_by(Vault.created_at, Vault.id)
    
    def update_vault(
        self,
        vault_id: uuid.UUID,
        user: User,
        name: Optional[str] = None,
        description: Optional[str] = None,
        password: Optional[str] = None,
        expire_files_after_days: Optional[int] = None
    ) -> Vault:
        """
        Update vault properties.
        
        Args:
            vault_id: Vault UUID
            user: User performing update
            name: New name
            description: New description
            password: New password (use empty string to remove)
            expire_files_after_days: New expiration policy
            
        Returns:
            Updated Vault object
        """
        vault = self.db.query(Vault).filter(Vault.id == vault_id).first()
        
        if not vault:
            raise VaultNotFoundError(VAULT_NOT_FOUND)
        
        # Only owner can update vault
        if vault.owner_id != user.id:
            from app.core.authorization import PermissionDeniedError
            raise PermissionDeniedError("Only vault owner can update vault")
        
        if name is not None:
            _seal_vault_name(vault, name)   # Standard: seals enc_name + NULLs name; refresh() below restores it

        if description is not None:
            if description:
                _seal_vault_description(vault, description)  # Standard: seals enc_description + NULLs it
            else:
                vault.description = vault.enc_description = None  # cleared
        
        # ✅ NEW: Handle password changes that require re-encrypting vault key
        if password is not None:
            from app.core.vault_key_utils import decrypt_vault_key, encrypt_vault_key
            from app.core.config import settings
            import json
            
            master_key = settings.encryption_key.encode()
            
            # Only re-encrypt if vault has encryption key
            if vault.encrypted_vault_key:
                # Decrypt vault key with old method
                old_encrypted_data = {
                    'encrypted_key': vault.encrypted_vault_key,
                    'salt': vault.key_salt,
                    'method': json.loads(vault.key_encryption_metadata).get('method') if vault.key_encryption_metadata else 'master_key',
                    'iterations': json.loads(vault.key_encryption_metadata).get('iterations', 100000) if vault.key_encryption_metadata else None,
                    'version': vault.key_version or 1
                }
                
                # Decrypt with master key (works for both password and non-password vaults)
                vault_key = decrypt_vault_key(old_encrypted_data, master_key=master_key)
                
                # Re-encrypt with new password (or master key if removing password)
                if password == "":
                    # Removing password - encrypt with master key
                    new_encrypted_data = encrypt_vault_key(vault_key, master_key=master_key)
                    vault.password_hash = None
                else:
                    # Setting/changing password - encrypt with password
                    new_encrypted_data = encrypt_vault_key(vault_key, password=password, master_key=master_key)
                    vault.password_hash = hash_password(password)
                
                # Update vault key encryption
                vault.encrypted_vault_key = new_encrypted_data['encrypted_key']
                vault.key_salt = new_encrypted_data['salt']
                vault.key_encryption_metadata = json.dumps({
                    'method': new_encrypted_data['method'],
                    'iterations': new_encrypted_data['iterations']
                })
            else:
                # Legacy vault without encryption key - just update password
                if password == "":
                    vault.password_hash = None
                else:
                    vault.password_hash = hash_password(password)
        
        if expire_files_after_days is not None:
            self.set_file_expiry(vault, expire_files_after_days=expire_files_after_days)
        
        vault.updated_at = datetime.now(timezone.utc)
        self.db.commit()
        self.db.refresh(vault)
        
        return vault

    def set_file_expiry(self, vault, *, expire_files_after_days=_UNCHANGED,
                        expire_files_unit=_UNCHANGED) -> int:
        """Change a vault's "expire files after" setting, in the caller's transaction (no commit),
        and return how many files lost their deadline. Either argument may be left out.

        ``expire_files_after_days`` is a whole number of units (``expire_files_unit``: minutes,
        hours or days): each file uploaded from now on is deleted that long after its upload. None
        or 0 turns expiry off, and the longest is 100 years (file_expiry.MAX_EXPIRY), checked
        against the unit the vault ends up with. Raises ValueError for anything else, with a
        message fit to show.

        A file's deadline is stamped on it at upload, and changing the setting does not move it:
        files already in the vault keep the deadline they have. Turning expiry off is different. It
        takes the deadline off every file in the vault, in this same transaction, so a vault whose
        expiry is off never has a file that can expire. Turning it on does the same first: a deadline
        found there was left behind, and would delete its file though it was given none.

        The vault row is locked first, FOR NO KEY UPDATE, the order every path that deletes a file
        takes. An upload finishing at the same moment either commits first, and loses its deadline
        with the others, or waits for this change and sees it (finalize_streaming_upload re-reads
        the setting under the same row lock)."""
        value, unit = expire_files_after_days, expire_files_unit
        if value is not _UNCHANGED and value is not None:
            bad = ValueError("expire_files_after_days must be a whole number, 0 or more "
                             "(0 turns expiry off)")
            if isinstance(value, bool) or (isinstance(value, float) and not value.is_integer()):
                raise bad
            try:
                value = int(value)
            except (TypeError, ValueError):
                raise bad from None
            if value < 0:
                raise bad
            value = value or None
        if unit is not _UNCHANGED and unit not in FILE_EXPIRY_UNITS:
            raise ValueError("expire_files_unit must be 'minutes', 'hours', or 'days'")

        def check_the_length():
            """Of the value and unit the vault will have: changing only the unit changes the length too."""
            file_expiry.check_not_too_long(
                vault.expire_files_after_days if value is _UNCHANGED else value,
                (vault.expire_files_unit or 'days') if unit is _UNCHANGED else unit)
        check_the_length()

        self.db.query(Vault.id).filter(Vault.id == vault.id).with_for_update(key_share=True).first()
        # What the vault has now, read under the lock: ``vault`` was loaded before it. Two people saving at once left
        # it at the other's days for the one who turned it off, whose value was the one already loaded: not written.
        self.db.refresh(vault, ["expire_files_after_days", "expire_files_unit"])
        check_the_length()
        was_off = file_expiry.expiry_is_off(vault.expire_files_after_days)
        if value is not _UNCHANGED:
            vault.expire_files_after_days = value
        if unit is not _UNCHANGED:
            vault.expire_files_unit = unit
        if was_off or file_expiry.expiry_is_off(vault.expire_files_after_days):
            return file_expiry.clear_vault_deadlines(self.db, vault.id)
        return 0
    
    def delete_vault(self, vault_id: uuid.UUID, user: User):
        """
        Delete a vault and all its contents: its rows (delete_vault_rows), then its directory through the
        gate (_destroy_vault_dir). The delete route does the two apart, so that the directory's removal
        runs off the event loop (VaultService.vault_dir_removal).

        Args:
            vault_id: Vault UUID
            user: User performing deletion
        """
        self.delete_vault_rows(vault_id, user)
        self._destroy_vault_dir(vault_id)

    def delete_vault_rows(self, vault_id: uuid.UUID, user: User, *, opened_with=...) -> None:
        """delete_vault's rows: the vault and everything it holds, in a few statements
        (delete_vaults_rows_at_once), committed. The vault's directory stays for the caller to remove
        through the gate, after the commit. ``opened_with``: the hash of the password the vault was opened with (None:
        it had none), when the caller asked for it; a vault whose password is another by now is not deleted."""
        # Read under its lock, which every deletion of a vault takes, and an owner's change: one that ended while this
        # waited for it leaves no vault here, or another's, and nothing to delete or to record a second time.
        vault = self.db.query(Vault).filter(Vault.id == vault_id).populate_existing().with_for_update().first()

        if not vault:
            raise VaultNotFoundError(VAULT_NOT_FOUND)
        
        # Owner-or-admin deletion — a read-only / shared member must not delete. NOTE:
        # the delete route runs get_vault() first, which gates READ with no
        # admin special-case, so a non-member admin is already blocked upstream; this admin arm
        # covers an admin who is a member (not a temporary one on a personal deployment). Fails closed.
        from app.core import run_admins
        if getattr(vault, 'room_id', None) is not None:
            # A secure room's vault is deleted by its room (app/core/rooms.py), which asks who may and deletes it
            # with delete_vaults_rows_at_once: never here, for anyone.
            from app.core.authorization import PermissionDeniedError
            raise PermissionDeniedError("A secure room's vault is deleted from its room.")
        elif vault.owner_id != user.id and not run_admins.rules_others_vaults(user):
            from app.core.authorization import PermissionDeniedError
            raise PermissionDeniedError("Only the vault owner or an admin can delete this vault")
        
        if opened_with is not ... and vault.password_hash != opened_with:
            raise InvalidPasswordError("Invalid vault password")

        # Commit the DB delete (cascade) BEFORE removing the physical dir: a rmtree sequenced before a
        # FAILED commit would zombify the whole vault (rows survive, files gone). After a successful
        # commit the dir is safely orphaned and best-effort removed. The database refuses to delete a
        # vault a legal hold keeps anything of (app/core/kept_tables.py); the directory's removal
        # checks it again. In a few statements, not through the ORM's cascades, which load and delete
        # the vault's files and folders a row at a time: seconds for every few thousand files, all of
        # them on the event loop of the request that deletes it.
        self.delete_vaults_rows_at_once([vault_id], user)
        self.db.commit()

    def delete_vaults_rows_at_once(self, vault_ids, actor) -> None:
        """The rows of ``vault_ids`` and everything they hold, in the caller's transaction and in three statements:
        their files, their folders, then the vaults, with the rest (members and their keys, links, shares, upload
        links, grants, favourites, unfinished uploads) by the database's own cascades, which every table that names
        a vault, a folder or a file has. The vaults' rows are locked before the three, in id order: whatever stores,
        deletes, replaces or renames a file holds its vault's row before the file's, and a legal hold takes its
        vaults' rows in that order, so whoever comes second waits and then finds what the first left. The files
        taken first, each held what the other waited for, and the database ended one of the two. The ORM's cascades
        (the Vault object deleted from a session) delete the same rows, a file at a time, which takes seconds for
        every few thousand files (tests/test_vault_rows_deleted_alike.py and its PostgreSQL twin compare the two row
        by row). Deleted as by ``actor`` (an account, or a name: what a kept row records, kept_tables.mark_deletes);
        a legal hold refuses it (the vaults trigger, as the statement runs). Nothing on the disk: once the caller
        has committed, it removes each vault's directory with remove_vault_dir, or through vault_dir_removal. For
        the deletion of a vault (delete_vault_rows) and the server's operator deleting a person with their data
        (app/core/host_accounts.py). What the session holds unsent is sent first: a change to a row these statements
        delete, or a new row naming one of the vaults, would otherwise fail at the commit. Afterwards the session
        holds no vault, folder or file object of them; another object it holds that names them (a storage grant, a
        link) stays in it."""
        from sqlalchemy import delete
        ids = list(vault_ids)
        if not ids:
            return
        self.db.query(Vault.id).filter(Vault.id.in_(ids)).order_by(Vault.id).with_for_update().all()
        kept_tables.mark_deletes(self.db, "deleted", actor)
        from app.core import rollback_markers
        rollback_markers.mark(self.db, rollback_markers.PQ_ONLY_VAULTS)   # vaults deleted without the ORM's objects
        self.db.flush()                     # what the session holds unsent goes before the statements (above)
        for statement in (delete(File).where(File.vault_id.in_(ids)), delete(Folder).where(Folder.vault_id.in_(ids)),
                          delete(Vault).where(Vault.id.in_(ids))):
            self.db.execute(statement.execution_options(synchronize_session=False))
        gone = set(ids)
        for obj in list(self.db.identity_map.values()):
            held = vars(obj)                  # what was loaded, read without loading anything again
            if (isinstance(obj, Vault) and held.get("id") in gone) or (
                    isinstance(obj, (File, Folder)) and held.get("vault_id") in gone):
                self.db.expunge(obj)

    def remove_vault_dir(self, vault_id) -> bool:
        """The directory of a vault whose rows a committed transaction deleted (delete_vaults_rows_at_once), removed
        as delete_vault removes it. Returns whether it was."""
        return self._destroy_vault_dir(vault_id)

    def create_folder(
        self,
        vault_id: uuid.UUID,
        name: str,
        user: User,
        parent_folder_id: Optional[uuid.UUID] = None,
        password: Optional[str] = None,
        zk_enc_name: Optional[str] = None,
        zk_name_bi: Optional[str] = None,
        zk_name_bi_candidates: Optional[list] = None,
        zk_name_key_version: Optional[int] = None,
        folder_id: Optional[uuid.UUID] = None,
    ) -> Folder:
        """
        Create a folder in a vault.

        Args:
            vault_id: Vault UUID
            name: Folder name (plaintext, Standard vaults; None for zero-knowledge)
            user: User creating folder
            parent_folder_id: Optional parent folder UUID
            password: Optional folder password
            zk_enc_name / zk_name_bi / zk_name_key_version: for ZERO-KNOWLEDGE vaults the
                folder name is encrypted IN THE BROWSER under the vault DEK; the server
                stores the opaque blob + client blind index + name epoch and the plaintext
                name column stays NULL (the server never sees the folder name).

        Returns:
            Created Folder object
        """
        # Verify vault access
        self.permission_service.require_vault_permission(
            user, vault_id, VaultPermissionEnum.WRITE
        )

        # Verify parent folder if specified
        if parent_folder_id:
            parent_folder = self.db.query(Folder).filter(
                Folder.id == parent_folder_id
            ).first()

            if not parent_folder or parent_folder.vault_id != vault_id:
                raise FolderNotFoundError("Parent folder not found or not in vault")

            # bound nesting depth so the tree can't grow deep enough to exhaust
            # rows/inodes or blow Python's recursion limit in the recursive folder delete.
            depth = 1
            ancestor = parent_folder
            while ancestor is not None and ancestor.parent_folder_id is not None:
                depth += 1
                if depth > 64:
                    raise ValueError("Folder nesting too deep (max depth 64)")
                ancestor = self.db.query(Folder).filter(
                    Folder.id == ancestor.parent_folder_id
                ).first()

        # Hash password if provided. NOTE: folder passwords are an UNIMPLEMENTED feature — the
        # create_folder HTTP endpoint never forwards a `password`, so this is always None in
        # practice, and no access path enforces a folder password even if one were set. See
        # get_folder() for the full state and what a real implementation must cover.
        password_hash = hash_password(password) if password else None

        vault = self.db.query(Vault).filter(Vault.id == vault_id).first()
        is_zk = getattr(vault, 'type', 'standard') == 'zero_knowledge'

        # Reject a duplicate name in the same parent (folders are NOT auto-replaced, unlike
        # files). This mirrors rename's uniqueness check and is enforced at rest by the
        # (vault, parent, name_bi) unique index; the pre-check turns the common case into a
        # clean 409 instead of relying on the IntegrityError path below.
        name = None if is_zk else item_names.for_a_folder(name)
        clash_name = zk_name_bi if is_zk else name
        # ZK: match every epoch's candidate so a folder created before a rotation (whose
        # index is at an old epoch) is still detected as a duplicate. Superset of the single
        # value; absent falls back to it. Standard: unchanged plaintext match.
        _cand = [c for c in dict.fromkeys(zk_name_bi_candidates or []) if isinstance(c, str)]
        if is_zk:
            clash_match = Folder.name_bi.in_(_cand) if _cand else (Folder.name_bi == zk_name_bi)
        else:
            clash_match = _name_match_filter(Folder, vault, clash_name)
        if self.db.query(Folder).filter(
            Folder.vault_id == vault_id,
            Folder.parent_folder_id == parent_folder_id,
            clash_match,
        ).first() is not None:
            raise DuplicateNameError("A folder with that name already exists in this location")

        # Folder ID: a CLIENT-supplied id (zero-knowledge v2 name binding — the browser seals
        # the name bound to this id) or a server-generated one; assigned now so the at-rest name
        # cipher key (per id) is available. The endpoint validates a client id is a fresh UUID.
        # Folder ids matter more here than they look. Deleting a folder removes rows and
        # nothing else -- the only `rmtree` on persistent storage is in `delete_vault` -- so
        # `<vault>/folders/<folder_id>/` outlives the folder, and any blob whose secure-delete
        # fell through its best-effort fallback is still inside it. Re-claim the folder id and the
        # file id and the old bytes are back at their exact path.
        if folder_id is not None and (
                self.db.query(Folder.id).filter(Folder.id == folder_id).first()
                or self._id_is_spent(folder_id)):
            raise ValueError("folder id already in use")
        folder = Folder(
            id=folder_id or uuid.uuid4(),
            # ZK: no plaintext name — store the browser-encrypted name + blind index + epoch.
            name=name,
            vault_id=vault_id,
            parent_folder_id=parent_folder_id,
            password_hash=password_hash,
            created_by=user.id,
        )
        if is_zk:
            folder.enc_name = zk_enc_name
            folder.name_bi = zk_name_bi
            folder.name_key_version = int(zk_name_key_version) if zk_name_key_version else 1
        else:
            # Encrypt the folder name at rest (Standard vaults) before persisting.
            _seal_named_object(vault, folder, is_file=False)

        self.db.add(folder)
        try:
            self.db.commit()
        except IntegrityError as e:
            # Lost a concurrent same-name folder-create race against the unique index. Or the vault, or the folder it
            # was to lie in, was deleted meanwhile: no name is taken then.
            self.db.rollback()
            if _names_a_row_that_went(e):
                if vault_is_gone(self.db, vault_id):
                    raise VaultNotFoundError("Vault not found. It may have been deleted.") from None
                raise DestinationGoneError('folder', "The folder this one was to lie in was deleted meanwhile. "
                                                     "Nothing was made.") from None
            raise DuplicateNameError("A folder with that name already exists in this location")
        self.db.refresh(folder)
        
        # Create physical directory, synced into its parent (see durable_write).
        folder_path = self._get_folder_path(vault_id, folder.id)
        durable_write.make_directories(folder_path)

        return folder

    def add_root_folder(self, vault: Vault, name: str, user: User) -> Folder:
        """A folder at the root of a Standard vault, added in the caller's transaction: flushed, never committed, so
        what the caller writes with it stands or falls with it, under whatever turn it holds (a person's main vault
        and its Shared folder, app/core/default_vault.py). The caller has checked that no folder there has the name,
        and makes its directory once it has committed (make_folder_directory). create_folder commits by itself."""
        folder = Folder(id=uuid.uuid4(), name=item_names.for_a_folder(name), vault_id=vault.id, created_by=user.id)
        _seal_named_object(vault, folder, is_file=False)
        self.db.add(folder)
        self.db.flush()
        return folder

    def make_folder_directory(self, vault_id: uuid.UUID, folder_id: uuid.UUID) -> None:
        """The folder's directory on disk, synced into its parent (see durable_write)."""
        folder_path = self._get_folder_path(vault_id, folder_id)
        durable_write.make_directories(folder_path)

    def _check_own_password(self, kind: str, item, user: User, supplied: Optional[str]) -> None:
        """A file's or a folder's own password (``kind`` is "file" or "folder"), under the vault password's
        attempt limit: the same limit and window (rate_limit_vault_attempts, or ..._admin for an administrator,
        and rate_limit_vault_window_seconds) and the same fail-closed, failure-only counter
        (app/core/vault_attempt_throttle.py), counted per file or folder and account. At the limit every attempt
        is refused before any password is read, the right one included, until the window ends; only a wrong
        password counts, and the same wrong one again counts nothing. A temporary session runs as its account and
        shares the account's count."""
        from app.core import rate_limit_settings
        from app.core import vault_attempt_throttle
        rate_key = f"rate_limit:{kind}:{item.id}:{user.id}"
        limit = rate_limit_settings.vault_attempts_limit(user)
        window = rate_limit_settings.effective("rate_limit_vault_window_seconds")
        if vault_attempt_throttle.over_limit(rate_key, limit, window):
            raise RateLimitExceededError(f"Too many {kind} password attempts. Please try again later.")
        if not supplied:
            raise PasswordRequiredError(f"{kind.capitalize()} password is required")
        if vault_attempt_throttle.wrong_password(rate_key, window, supplied, item.password_hash):
            raise InvalidPasswordError(f"Invalid {kind} password")

    def get_folder(
        self,
        folder_id: uuid.UUID,
        user: User,
        folder_password: Optional[str] = None
    ) -> Folder:
        """Get a folder with access verification.

        UNIMPLEMENTED FEATURE — folder passwords are NOT wired end-to-end yet, and this method
        is currently the ONLY reader of ``Folder.password_hash`` and has no callers. Folder
        passwords are a planned, not-yet-shipped feature: today no endpoint SETS one (the
        ``create_folder`` HTTP endpoint never forwards a password to ``create_folder`` below, and
        there is no set/clear-password endpoint), and no access path ENFORCES one — file listing,
        download, delete, rename and upload all authorize on the VAULT (and any file's own
        password), never on a containing folder's password, on both the REST and SFTP surfaces.
        The ``has_password`` flag emitted for folders in listings is therefore cosmetic today.

        When this feature is implemented it must be enforced as a nearest-protected-ANCESTOR walk
        at every file/folder access path (listing, download, delete, rename, upload) on BOTH REST
        and SFTP, plus a share-time ancestor check — not merely on a single folder via this method
        — otherwise a file inside a protected folder would stay reachable with only the vault
        password. Until then a folder cannot obtain a ``password_hash`` through the shipped API, so
        there is no live bypass; the gap is latent (a legacy DB row with a folder password set
        out-of-band would NOT be enforced).
        """
        folder = self.db.query(Folder).filter(Folder.id == folder_id).first()
        
        if not folder:
            raise FolderNotFoundError("Folder not found")
        
        # Check vault access
        self.permission_service.require_vault_permission(
            user, folder.vault_id, VaultPermissionEnum.READ
        )
        
        # Check folder password if set, under the vault password's attempt limit
        if folder.password_hash:
            self._check_own_password("folder", folder, user, folder_password)

        return folder
    
    def upload_file(
        self,
        vault_id: uuid.UUID,
        file_name: str,
        file_content: bytes,
        user: User,
        folder_id: Optional[uuid.UUID] = None,
        password: Optional[str] = None,
        mime_type: Optional[str] = None
    ) -> File:
        """
        Upload and encrypt a file.
        
        Args:
            vault_id: Vault UUID
            file_name: Original file name
            file_content: File content bytes
            user: User uploading file
            folder_id: Optional folder UUID
            password: Optional file password
            mime_type: Optional MIME type
            
        Returns:
            Created File object
        """
        # RETIRED: this whole-file AES-256-GCM writer is no longer used — every upload
        # goes through upload_file_streaming (the AES-GCM chunked stream that binds each
        # chunk's AAD to vault_id+file_id). It wrote a format (DockVault + 0x01) that
        # download_file no longer reads, so re-wiring it would silently create
        # undecryptable blobs. Guard it off rather than leave a latent foot-gun.
        raise NotImplementedError(
            "VaultService.upload_file is retired; use upload_file_streaming "
            "(the AES-GCM chunked at-rest stream)."
        )

    def upload_file_streaming(
        self,
        vault_id: uuid.UUID,
        file_name: str,
        user: User,
        folder_id: Optional[uuid.UUID] = None,
        password: Optional[str] = None,
        mime_type: Optional[str] = None,
        file_id: Optional[uuid.UUID] = None,
    ) -> tuple[File, object]:
        """
        Start a streaming file upload.
        Returns File object and a context manager for writing chunks.
        
        Args:
            vault_id: Vault UUID
            file_name: Original file name
            user: User uploading file
            folder_id: Optional folder UUID
            password: Optional file password
            mime_type: Optional MIME type
            
        Returns:
            Tuple of (File object, StreamingUploadContext)
        """
        from app.services.streaming_upload import StreamingUploadContext
        from app.core.security import GcmChunkStreamCodecV2, IdentityChunkCodec, calculate_file_checksum
        
        # Verify vault access
        self.permission_service.require_vault_permission(
            user, vault_id, VaultPermissionEnum.WRITE
        )
        
        vault = self.db.query(Vault).filter(Vault.id == vault_id).first()
        
        # Verify folder if specified
        if folder_id:
            folder = self.db.query(Folder).filter(Folder.id == folder_id).first()
            if not folder or folder.vault_id != vault_id:
                # Deleted since the caller asked for it: the same answer as when it goes while the file is written
                # (finalize_streaming_upload). Never the vault's top instead: the file would land where nobody put
                # it, and take the place of a file of its name there.
                raise DestinationGoneError('folder')

        # File ID: a CLIENT-supplied id (zero-knowledge v2 name binding — the browser seals the
        # name bound to this id before the row exists) or a server-generated one. The endpoint
        # validates a client id is a fresh UUID; this is belt-and-suspenders against a collision.
        # Defence in depth, and honestly so: today the only caller that passes a client-chosen
        # file_id is the chunked-upload completion, which checks the same two things first and
        # answers with a clean 409 rather than this ValueError. So removing the ledger half of
        # THIS check currently fails no test -- it was mutated to confirm that. It stays because
        # this is the one place every upload path goes through, so a future caller that starts
        # accepting a client id is covered without anyone remembering to add it.
        if file_id is not None and (
                self.db.query(File.id).filter(File.id == file_id).first()
                or self._id_is_spent(file_id)):
            raise ValueError("file id already in use")
        file_id = file_id or uuid.uuid4()
        # The blob's name on disk is NOT the row id, and that is the entire fix for one of the two
        # defects here. While they were the same string, two completions carrying one client-chosen
        # id opened the same path 'wb' and interleaved; the loser hit the primary-key violation and
        # its cleanup deleted the blob at that path -- the WINNER'S committed bytes, leaving a live
        # row with nothing behind it. With a name of its own, each writer owns its own file and a
        # loser's cleanup can only reach its own.
        #
        # Nothing reconstructs this path from the id: `_get_file_storage_path` has exactly one
        # caller (here), and every later read and delete goes through the `storage_path` column
        # recorded below. So existing rows keep working untouched and there is no migration. It
        # does NOT address re-claiming a retired id -- the transcript binds the row id, not the
        # path -- which is what the check above and the ledger behind it are for.
        storage_path = self._get_file_storage_path(vault_id, uuid.uuid4(), folder_id)
        # Any directory made here is on the disk before the file in it is; the context below syncs
        # the file and its name when it is closed, before the caller commits the row.
        # While it is written it has another name (app/core/part_files.py).
        try:
            durable_write.make_directories(storage_path.parent)
            part_path = part_files.path_for(self.storage_path, storage_path)
        except OSError as error:
            _refuse_when_full(error)
            raise
        
        # Detect MIME type if not provided
        if not mime_type:
            mime_type, _ = mimetypes.guess_type(file_name)
        
        # Hash password if provided
        password_hash = hash_password(password) if password else None
        
        # Calculate expiration if vault has policy
        expires_at = calculate_file_expiration(vault)
        
        # Zero-knowledge vaults store the CLIENT's ciphertext verbatim — the server
        # performs no encryption and cannot read the content. Standard vaults use the
        # AES-256-GCM chunked stream whose per-chunk AAD binds the blob to THIS
        # vault+file (so a stored blob can't be swapped between vaults/files).
        is_zk = getattr(vault, 'type', 'standard') == 'zero_knowledge'
        # New Standard writes use 0x20. Existing 0x10 and legacy Fernet blobs keep being read;
        # there is no bulk rewrite, and this does not introduce the first blob-rewriting migration
        # in this codebase.
        codec = IdentityChunkCodec() if is_zk else GcmChunkStreamCodecV2(vault_id, file_id)

        # Create streaming context
        # The storage volume keeps a floor of free space (app/core/free_space.py): looked at as the bytes are
        # written, so one transfer of any size cannot run the disk to its end. A refusal removes the file.
        from app.core import free_space

        def _no_more_room(room):
            raise _disk_refusal(room)
        context = StreamingUploadContext(
            file_id=file_id,
            storage_path=storage_path,
            codec=codec,
            guard=free_space.WriteGuard(storage_path.parent, _no_more_room),
            part_path=part_path,
            full=_refuse_when_full,
        )
        
        # File object will be created after upload completes with actual size
        file_info = {
            'id': file_id,
            'name': sanitize_filename(file_name),
            'original_name': file_name,
            'vault_id': vault_id,
            'folder_id': folder_id,
            'mime_type': mime_type,
            'storage_path': str(storage_path.relative_to(self.storage_path)),
            'row_begun': False,       # finalize_streaming_upload says when: only then may a row name the file
            'is_encrypted': True,
            'password_hash': password_hash,
            'expires_at': expires_at,
            'uploaded_by': user.id,
            # A temporary credential sends as its owner but is told no number of theirs (account_limits.told_as_owner).
            'uploaded_by_temporary': bool(getattr(user, '_is_temp_session', False)),
            'vault': vault
        }
        
        return file_info, context
    
    @staticmethod
    def _has_the_name(vault, filename=None, name_bi=None, name_bi_candidates=None):
        """The condition for a file that has this name, or None where no name is given."""
        candidate_vals = [c for c in dict.fromkeys(name_bi_candidates or []) if isinstance(c, str)]
        if candidate_vals:
            # Every row whose index is in the match set, not just the one at the uploader's current
            # epoch -- an existing file sealed before a rotation carries an old-epoch index the single
            # value would miss, leaving both rows under different name_bi values. A superset of the
            # single-value match (name_bi is expected among the candidates), so it never matches
            # fewer rows, only the older same-name ones.
            return File.name_bi.in_(candidate_vals)
        if name_bi is not None:
            return File.name_bi == name_bi
        if filename is not None:
            return _name_match_filter(File, vault, filename)
        return None

    def files_in_the_way(self, vault, vault_id, folder_id, may_replace, *, filename=None, name_bi=None,
                         name_bi_candidates=None, locked=False) -> list:
        """The ids of the files that have the name in the folder (None: the vault's root), when one of them is not among
        ``may_replace``, the ones the write was told to replace; else none. All of them: a zero-knowledge vault can
        have two of one name, sealed under different keys, and whoever is told of one at a time never gets past them.
        An expired file holds no name. ``locked``: their rows are held until the transaction ends; the caller holds
        the vault's."""
        match = self._has_the_name(vault, filename, name_bi, name_bi_candidates)
        if match is None:
            return []
        found = self.db.query(File.id).filter(File.vault_id == vault_id, File.folder_id == folder_id, match,
                                              file_expiry.live_clause())
        if locked:
            found = found.with_for_update(of=File)
        ids = [fid for (fid,) in found.all()]
        return [] if may_replace.issuperset(ids) else ids

    def _stage_same_name_replacement(self, vault, vault_id, folder_id, *,
                                     filename: Optional[str] = None,
                                     name_bi: Optional[str] = None,
                                     name_bi_candidates: Optional[list] = None,
                                     actor=None, but_not: Optional[uuid.UUID] = None,
                                     may_replace=None, went: Optional[list] = None) -> List[str]:
        """Mark prior same-name File rows in (vault, folder) for deletion as part of the
        CALLER's open transaction (NO commit here) and return their on-disk blob paths,
        decrementing vault stats for each.

        This is the replace-on-clash step done BEFORE the replacement row is inserted, in
        the SAME transaction — so the old and new rows never coexist under the
        (vault_id, folder_id, name_bi) unique index, while a rollback still leaves the old
        file fully intact (its blob is only removed from disk by _remove_blobs AFTER the
        commit succeeds). Zero-knowledge matches on the client blind index; Standard matches
        the per-vault blind index OR the plaintext column (un-backfilled legacy rows). Under a legal
        hold the replaced row is kept as ``replaced`` by ``actor`` (app/core/kept_tables.py).
        ``but_not``: a row that stays whatever it is called (the file a rename puts in the others' place).
        ``may_replace``: said, only these go, and files that have expired. One renamed to the name after the caller's
        look at what stands there is not among them: it stays, and the unique index refuses the insert. A file sealed
        before names had an index (zero-knowledge) has none to be found by: there the word of whoever can read the
        name is taken. One that has an index and not this name was renamed meanwhile, and stays.
        ``went``: a list, given the id of each file marked here, for the activity log."""
        match = self._has_the_name(vault, filename, name_bi, name_bi_candidates)
        if match is None:
            return []
        if may_replace and name_bi is not None:
            match = or_(match, and_(File.name_bi.is_(None), File.enc_name.isnot(None), File.id.in_(may_replace)))
        paths: List[str] = []
        files = []
        # Vault row, then the matching file rows, locked: the expiry sweep's order. A row the sweep
        # deleted first is not returned by the locked read, so its size is not taken off the
        # vault's counters a second time.
        self.db.query(Vault.id).filter(Vault.id == vault_id).with_for_update(key_share=True).first()
        for ex in self.db.query(File).filter(
            File.vault_id == vault_id,
            File.folder_id == folder_id,
            match,
            *([File.id != but_not] if but_not is not None else []),
            *([or_(File.id.in_(may_replace), not_(file_expiry.live_clause()))] if may_replace is not None else []),
        ).with_for_update(of=File).all():
            if not paths:
                kept_tables.mark_deletes(self.db, "replaced", actor)
            paths.append(ex.storage_path)
            files.append((ex.id, ex.storage_path))
            self._adjust_vault_totals(vault, -(ex.size_bytes or 0), -1)
            self.db.delete(ex)
        if went is not None:
            went.extend(str(one) for one, _ in files)
        if paths:
            self._about_to_remove(files)
            # Force the DELETEs to hit the DB NOW, before the caller inserts the replacement
            # row. SQLAlchemy's unit-of-work otherwise orders INSERTs ahead of DELETEs within
            # a flush, which would momentarily put the new row alongside the old one and trip
            # the (vault_id, folder_id, name_bi) unique index. Same transaction, so a later
            # rollback still restores the old rows.
            self.db.flush()
        return paths

    def free_name_in_folder(self, vault_id, folder_id, name: str) -> str:
        """The name a file is stored under when it must not replace and must not be refused: ``name``
        when no file in the folder (None: the vault's root) has it, else the first free ``name (2).ext``,
        ``name (3).ext``, ... (numbered_name). Read by the blind index, as the unique index is. Called
        by finalize_streaming_upload under the vault's row lock, so two files finishing into the vault
        cannot both be given the same free name."""
        from app.core.security import name_blind_index

        def taken(candidate: str) -> bool:
            q = self.db.query(File.id).filter(File.vault_id == vault_id,
                                              File.name_bi == name_blind_index(vault_id, candidate))
            q = q.filter(File.folder_id.is_(None)) if folder_id is None else q.filter(File.folder_id == folder_id)
            return q.first() is not None

        if not taken(name):
            return name
        for n in range(2, 1000):
            candidate = numbered_name(name, n)
            if not taken(candidate):
                return candidate
        return numbered_name(name, int(uuid.uuid4().hex[:8], 16))

    _notes = ()             # of the files this one's transaction deletes, until their bytes are gone

    def _about_to_remove(self, files) -> None:
        """Note on the disk which bytes go once this transaction has committed, so that a stop of the server in
        between leaves none for good (app/core/removal_notes.py). ``files``: (id, stored path) of each. Before each
        commit that deletes files' rows."""
        note = removal_notes.write(self.storage_path, files)
        if note is not None:
            self._notes = (*self._notes, note)

    def _removed(self, rel_paths) -> None:
        """The bytes at ``rel_paths`` are gone: the notes that name no others are done with."""
        done = {str(rel) for rel in rel_paths}
        for note in [note for note in self._notes if done.issuperset(note.rel_paths)]:
            self._notes = tuple(other for other in self._notes if other is not note)
            note.over()

    def _remove_blobs(self, rel_paths: List[str]) -> None:
        """Securely remove on-disk encrypted blobs by storage_path (relative to the storage
        root), except those a legal hold keeps. Best-effort: a failure here only orphans a blob,
        never the committed DB state."""
        self._destroy_blobs(rel_paths, path='replacement')

    def _remove_now_or_later(self, rel_paths: List[str], still_to_remove: Optional[List[str]]) -> None:
        """_remove_blobs, or, for a caller on the event loop, only a word that it is still to be done: the paths go into
        its list, and it carries out removal_of with them."""
        if still_to_remove is None:
            self._remove_blobs(rel_paths)
        else:
            still_to_remove.extend(rel_paths)

    def removal_of(self, rel_paths: List[str]):
        """_remove_blobs in steps, a generator as deletion_of_file is once its row is gone: it yields the function that
        overwrites and removes the bytes, or None when a legal hold keeps them all."""
        if rel_paths:
            gone, kept, _ = self._what_no_hold_keeps(rel_paths)
            if kept:
                self._record_kept(kept)
            yield functools.partial(self._destroy, gone, fallback=False, path='replacement') if gone else None
            self._removed(rel_paths)

    def _names_the_file(self, file_info: dict) -> Optional[bool]:
        """Whether a row names the stored file of an upload that ended with an error; None when nobody can say. An
        error says little about that: a connection that breaks at the commit leaves the caller with an error, and the
        row there, or not there yet: the database may still have that commit before it. So the vault's row is waited
        for first, which the transaction of the upload holds to its end (_claim_room); then the database is asked, in
        the same new transaction, which ends here. Not on the event loop: the wait is as long as a finish's."""
        try:
            for once_more in (True, False):
                self.db.rollback()
                try:
                    with self._waiting_longer():
                        self.db.query(Vault.id).filter(Vault.id == file_info['vault_id']).with_for_update(
                            key_share=True).first()
                    row = self.db.query(File.id).filter(File.id == file_info['id'],
                                                        File.storage_path == file_info['storage_path']).first()
                    self.db.rollback()
                    return row is not None
                except Exception as e:  # noqa: BLE001 -- the connection that broke: the next one is new
                    if not once_more or getattr(getattr(e, 'orig', None), 'pgcode', None) == _LOCK_WAIT_RAN_OUT:
                        raise
        except Exception as e:  # noqa: BLE001
            with contextlib.suppress(Exception):          # the caller has an error of its own to answer with
                self.db.rollback()
            safe_event('upload.row-check.failed', e)
        return None

    def remove_unrecorded(self, file_info: dict) -> None:
        """Remove the stored file of an upload that failed, unless a row names it (_names_the_file). A file it cannot
        be asked about stays: bytes nobody needs can be found later, a person's file removed cannot be brought
        back. One whose row was never begun needs no question: a finish that waited too long for the vault's row would
        wait as long again, and then leave the file."""
        if file_info.get('row_begun') is False or self._names_the_file(file_info) is False:
            self._remove_blobs([file_info['storage_path']])

    @contextlib.contextmanager
    def gone_unless_recorded(self, file_info: dict):
        """Around the steps that give a file, whole on the disk by now, its row: when any of them fails the file is
        removed, unless its row is there all the same (remove_unrecorded). Without a row nobody sees the file, can
        delete it or is counted for it, and no sweep looks for one."""
        try:
            yield
        except BaseException:
            self.remove_unrecorded(file_info)
            raise

    def _destroy_blobs(self, rel_paths, *, fallback: bool = False, path: str = '') -> List[str]:
        """Destroy committed blobs (storage paths relative to the storage root), after their rows'
        deletion committed: every destruction of a committed blob comes here. A blob a legal hold
        keeps (its row is in held_files, app/core/kept_tables.py) is skipped, which is checked
        before secure_delete and its fallback, and its keeping recorded (held_file_kept). When the
        check itself fails, nothing is destroyed: an orphan blob can be cleaned up later, a kept one
        destroyed cannot be brought back. ``fallback``: when secure_delete fails, overwrite and
        unlink by hand (delete_file's way); otherwise a blob that will not go is logged, under the
        event code of the ``path`` that destroys it (``replacement``, ``expiry``), and left.
        A session whose transaction already failed (an upload's error path, ahead of its own
        rollback) cannot answer the check: it is rolled back and asked once more. Every caller has
        committed the deletion of the rows whose blobs it destroys (or never committed the blob's
        row at all), so the rows the check reads are committed ones and the answer is the same.
        Returns the paths kept."""
        gone, kept, kept_paths = self._what_no_hold_keeps(rel_paths)
        self._destroy(gone, fallback=fallback, path=path)
        self._removed(rel_paths or [])
        if kept:
            self._record_kept(kept)
        return kept_paths

    def _what_no_hold_keeps(self, rel_paths):
        """The database's half of _destroy_blobs: ``(the paths to destroy, the kept files' rows, the kept paths)``."""
        paths = [str(p) for p in dict.fromkeys(rel_paths or []) if p]
        if not paths:
            return [], [], []
        try:
            kept = kept_tables.kept_rows(self.db, paths)
        except Exception:  # noqa: BLE001
            try:
                self.db.rollback()
                kept = kept_tables.kept_rows(self.db, paths)
            except Exception as e:  # noqa: BLE001
                safe_event('blob.keep-check.failed', e)
                try:
                    self.db.rollback()
                except Exception:  # noqa: BLE001
                    pass
                return [], [], paths
        kept_paths = {row[2] for row in kept}
        for note in self._notes if kept_paths else ():      # the hold's own purge removes these, and notes them then
            note.kept.update(kept_paths)
        return [rel for rel in paths if rel not in kept_paths], kept, sorted(kept_paths)

    def _destroy(self, rel_paths, *, fallback: bool, path: str = '') -> None:
        """The disk's half of _destroy_blobs, for what its first half let go. Uses no database, and raises nothing. A
        large file takes seconds, so in the web server it runs off the event loop (deletion_of_file)."""
        for rel in rel_paths:
            try:
                blob = self.storage_path / rel
                if not blob.exists():
                    continue
            except Exception as e:  # noqa: BLE001
                safe_event('blob.remove.failed', e)
                continue
            try:
                self.encrypted_storage.secure_delete(blob)
            except Exception as e:  # noqa: BLE001
                # The blob's relative path is a storage path; the exception carries the
                # ABSOLUTE one on an OSError. Neither belongs in a log an operator pastes.
                if not fallback:
                    # Literal codes only: an event code is never built from a value.
                    if path == 'replacement':
                        safe_event('blob.replace-cleanup.failed', e)
                    elif path == 'expiry':
                        safe_event('expired-blob.remove.failed', e)
                    else:
                        safe_event('blob.remove.failed', e)
                    continue
                safe_event('blob.secure-delete.failed-using-fallback', e)
                try:
                    overwrite(blob)
                    blob.unlink()
                except Exception as fallback_error:  # noqa: BLE001
                    safe_event('blob.fallback-delete.failed', fallback_error)
                    # Last resort: just delete (best-effort -- the row is already gone)
                    try:
                        blob.unlink()
                    except Exception:  # noqa: BLE001
                        pass

    def _record_kept(self, kept) -> None:
        """One held_file_kept audit row per kept file, in a transaction of its own (its deletion has
        committed). Best-effort: the file is kept whether or not its row is written."""
        from app.services.audit_logger import AuditLogger
        try:
            audit = AuditLogger(self.db)
            for file_id, vault_id, _path, reason in kept:
                self.db.add(audit.build_row(
                    action='held_file_kept', status='success', resource_type='file',
                    resource_id=str(file_id),
                    details={'vault_id': str(vault_id), 'kept_reason': reason}))
            self.db.commit()
        except Exception as e:  # noqa: BLE001
            safe_event('held-file-kept.audit.failed', e)
            try:
                self.db.rollback()
            except Exception:  # noqa: BLE001
                pass

    def _destroy_vault_dir(self, vault_id) -> bool:
        """Remove a deleted vault's directory, unless a legal hold keeps anything of the vault (the
        vaults trigger refuses such a vault's deletion; this is the gate behind it). Fails closed:
        when that cannot be checked, the directory stays. Returns whether it was removed. Both halves
        of the gate (vault_dir_removal) at once."""
        removal = self.vault_dir_removal(vault_id)
        return removal is not None and removal()

    def vault_dir_removal(self, vault_id):
        """The gate for a deleted vault's directory, in two halves. This one asks the legal holds, on
        this session: when they keep anything of the vault, or cannot be asked, it returns None and the
        directory stays. Otherwise it returns the other half, a function of no arguments that removes
        the directory and returns whether it did. That half uses no database, so the delete route runs
        it off the event loop (app/core/off_loop.py: run_removal_to_end) once its own transaction has
        ended."""
        vault_dir = self._get_vault_path(vault_id)
        try:
            if kept_tables.vault_keeps(self.db, vault_id):
                return None
        except Exception as e:  # noqa: BLE001
            safe_event('vault.keep-check.failed', e)
            try:
                self.db.rollback()
            except Exception:  # noqa: BLE001
                pass
            return None

        def remove() -> bool:
            if not vault_dir.exists():
                return False
            try:
                shutil.rmtree(vault_dir)
            except Exception as _e:  # noqa: BLE001
                safe_event('vault.dir-removal.failed', _e)
                return False
            return True
        return remove

    def _adjust_vault_totals(self, vault, size_delta, count_delta):
        """Move a vault's size and file counters by a delta, atomically and never below zero.

        In SQL, for the same reason the increment is: `vault.total_size_bytes -= n` in Python reads
        the value this session loaded, subtracts, and writes the whole number back, so it erases any
        change another session committed in between. On the way up that loses stored bytes and
        unbounds the size limit. On the way down it does the same in reverse -- and two of the
        subtraction sites had no floor at all, so a lost update could drive the counter negative,
        which the limit check reads as free headroom.

        GREATEST is applied in the database rather than in Python for the same reason as the
        arithmetic: a floor computed from a stale read is not a floor.
        """
        self._adjust_vault_totals_by_id(vault.id, size_delta, count_delta)

    def _adjust_vault_totals_by_id(self, vault_id, size_delta, count_delta):
        """:meth:`_adjust_vault_totals` for a caller that holds the vault's id but not its row."""
        self.db.query(Vault).filter(Vault.id == vault_id).update(
            {
                Vault.total_size_bytes: func.greatest(
                    0, func.coalesce(Vault.total_size_bytes, 0) + size_delta),
                Vault.file_count: func.greatest(
                    0, func.coalesce(Vault.file_count, 0) + count_delta),
            },
            synchronize_session=False,
        )

    def take_storage_turn(self, owner_of=None):
        """Take this transaction's turn at the deployment's stored total, and return the deployment's
        storage limit in bytes: None when it has none, and then no turn is taken. Decided once per
        transaction; asked again in it, this answers as it did the first time.

        The turn is a transaction-level advisory lock, let go at the commit or the rollback. Every
        finish takes it before it locks its vault's row (_claim_room), so a finish waiting its turn
        holds no row lock, and a request that opens that vault does not wait behind the deployment's
        queue. A caller that locks the vault's row itself before it calls finalize_streaming_upload
        (a zero-knowledge completion, an SFTP write) calls this first, for the same order; finalize
        then reuses the decision, so a limit set meanwhile cannot put the turn after the row. The
        wait is up to STORAGE_TURN_WAIT_SECONDS (_waiting_longer).

        ``owner_of``: the vault the file goes into. Its owner's turn at what their vaults store is
        taken right after the deployment's, and before the vault's row, when the owner has a storage
        limit (owner_limits); a caller that locks the row itself names the vault here for that order."""
        held = self.db.info.get(STORAGE_TURN_TAKEN)
        if held is not None and held[0] is not None and held[0] is self.db.get_transaction():
            cap = held[1]
        else:
            cap = deployment_storage_limit_bytes(self.db)
            if cap is not None and self._on_postgres():
                from sqlalchemy import text
                with self._waiting_longer():
                    self.db.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"),
                                    {"c": STORAGE_TURN[0], "k": STORAGE_TURN[1]})
                from app.core import settings_store
                settings_store.forget(self.db)
                # Asked again under the turn: a limit saved while this finish waited for it is the one that holds.
                cap = deployment_storage_limit_bytes(self.db)
            self.db.info[STORAGE_TURN_TAKEN] = (self.db.get_transaction(), cap)
        if owner_of is not None:
            self.owner_limits(owner_of)
        return cap

    def owner_limits(self, vault):
        """(the owner of ``vault``, their limits in force: app/core/account_limits.py), or (None, None) for a vault
        whose owner cannot be read. When the owner's storage limit bounds what their vaults store (the deployment
        counts stored bytes: account_limits.STORED_KEY, off by default, and the owner has a limit) their turn at
        it is taken, held until this transaction ends, so two files finishing into two of their vaults at once read
        each other's bytes; otherwise no turn is taken, as before. Decided once per transaction and vault; asked
        again in it, this answers as it did.
        The exemption is the owner's where they sign in (account_limits.exempt_where_they_sign_in), whoever sends
        the file."""
        owner_id = getattr(vault, 'owner_id', None)
        if owner_id is None:
            return None, None
        txn = self.db.get_transaction()
        held = self.db.info.get(OWNER_TURN_TAKEN)
        if held is not None and held[0] is txn and held[1] == owner_id:
            return held[2]
        from app.core import account_limits
        owner = self.db.query(User).filter(User.id == owner_id).first()
        limits = None
        if owner is not None:
            limits = account_limits.effective_limits(
                self.db, owner, exempt=account_limits.exempt_where_they_sign_in(owner))
            if limits.stored_limit is not None:
                with self._waiting_longer():
                    account_limits.take_stored_turn(self.db, owner.id)
                # Asked again under the turn: the deployment's defaults as they are now.
                limits = account_limits.effective_limits(
                    self.db, owner, exempt=account_limits.exempt_where_they_sign_in(owner))
        decided = (owner, limits)
        self.db.info[OWNER_TURN_TAKEN] = (txn, owner_id, decided)
        return decided

    def _on_postgres(self) -> bool:
        bind = self.db.get_bind()
        return bind is not None and bind.dialect.name == "postgresql"

    @contextlib.contextmanager
    def _waiting_longer(self):
        """Let the lock waits inside wait up to STORAGE_TURN_WAIT_SECONDS rather than the connection's
        lock_timeout (app/core/database.py), then put it back. A burst of finishes queues behind one
        another, each holding the turn, or its vault's row, for its row and its commit; the wait runs
        off the event loop. A wait that runs out raises, and the caller's rollback puts the setting back."""
        if not self._on_postgres():
            yield
            return
        from sqlalchemy import text
        before = self.db.execute(text("SELECT current_setting('lock_timeout')")).scalar()
        self.db.execute(text("SELECT set_config('lock_timeout', :wait, true)"),
                        {"wait": f"{STORAGE_TURN_WAIT_SECONDS * 1000}ms"})
        yield
        self.db.execute(text("SELECT set_config('lock_timeout', :wait, true)"), {"wait": before})

    def _claim_room(self, file_info: dict, total_size: int) -> None:
        """Refuse a file the vault's size limit or the deployment's storage limit has no room for;
        otherwise hold that room until this transaction ends.

        A check that reads a total, decides, and commits later lets two files that finish at the
        same moment both pass where together they would not. While every upload finished on the
        event loop, nothing ran between the read and the commit. Uploads, copies and moves now finish
        in threads of their own (app/core/off_loop.py), so the turns are taken in the database:

        - when the deployment has a storage limit, the deployment's turn first (take_storage_turn):
          one finish at a time across every vault reads the deployment's stored total and commits;
        - then the vault's row, FOR NO KEY UPDATE as every writer of it takes it (the replace below,
          set_file_expiry, a file or folder delete), and its stored total and limit are read under
          the lock. A file finishing into the same vault waits for this one's commit, then reads a
          total that counts it.

        Always in that order, and a finish needs no other vault's row while it holds them, so two
        finishes never each hold what the other waits for. Both are let go at this transaction's
        commit or rollback. Nothing slow runs under them: the file is encrypted and on the disk
        already, and what is left is its row and the commit.

        A refusal rolls the transaction back, removes the new file (a copy or a move has no removal
        of its own) and raises StorageLimitExceeded; DestinationGoneError when the vault was deleted
        meanwhile. The file counts whole, also when it replaces a file of the same name, as in the
        callers' own checks.

        The vault's owner's limits too (app/core/account_limits.py), whoever sends the file: their
        file size (``kind`` 'file_size', ``used`` the file's size), and, when the deployment counts
        stored bytes (account_limits.STORED_KEY, off by default), their storage limit on what the
        vaults they own store, read under the owner's turn, taken with the deployment's before the
        vault's row (take_storage_turn): ``kind`` 'account', ``used`` what those vaults store, ``cap``
        their room (the limit and what others gave them).

        A secure room's limit, on what all its vaults store together, under the room's turn, taken before the
        vault's row (app/core/rooms.py, take_storage_turn): ``kind`` 'room'."""
        from app.core import account_limits, storage_quota
        vault_obj = file_info.get('vault')
        cap = self.take_storage_turn(owner_of=vault_obj)
        owner, owner_limits = self.owner_limits(vault_obj)
        from app.core import rooms
        if rooms.is_room_vault(vault_obj):
            with self._waiting_longer():
                rooms.take_storage_turn(self.db, vault_obj)
        own = (owner is not None and file_info.get('uploaded_by') == owner.id
               and not file_info.get('uploaded_by_temporary'))
        if owner_limits is not None and total_size > owner_limits.file_size_bytes:
            self._give_up(file_info, StorageLimitExceeded(
                account_limits.file_size_refusal(total_size, owner_limits.file_size_bytes, own=own),
                kind='file_size', used=total_size, cap=owner_limits.file_size_bytes))
        with self._waiting_longer():
            locked = (self.db.query(Vault.total_size_bytes, Vault.size_limit)
                      .filter(Vault.id == file_info['vault_id'])
                      .with_for_update(key_share=True).first())
        if locked is None:
            # Deleted while the file was written: a row inserted now would fail on the vault it names.
            self._give_up(file_info, DestinationGoneError('vault'))
        stored, limit = int(locked.total_size_bytes or 0), locked.size_limit
        if limit and stored + total_size > limit:
            self._give_up(file_info, StorageLimitExceeded(
                "The file would exceed the vault's size limit",
                kind='vault', used=stored, cap=limit))
        short = rooms.storage_short(self.db, vault_obj, total_size, credit=file_info.get('stored_credit') or 0)
        if short is not None:
            self._give_up(file_info, _room_refusal(short))
        if owner_limits is not None and owner_limits.stored_limit is not None and total_size > 0:
            owned, given = account_limits.owned_room(self.db, owner.id)
            room = int(owner_limits.stored_limit) + given
            # A move between two vaults of one owner: the bytes leave the source as they reach the destination,
            # so they are counted once (move_file sets the credit; anything else has none).
            owned = max(0, owned - int(file_info.get('stored_credit') or 0))
            if owned + total_size > room:
                self._give_up(file_info, StorageLimitExceeded(
                    account_limits.storage_refusal(owned, room, total_size, own=own),
                    kind='account', used=owned, cap=room))
        # The free space the storage volume keeps, with this file's bytes on it already (app/core/free_space.py).
        # The disk counts every file finishing at once, so this needs no turn.
        from app.core import free_space
        short = free_space.short_of(0, self.storage_path)
        if short is not None:
            self._give_up(file_info, _disk_refusal(short))
        if cap is None:
            return
        used = deployment_storage_used(self.db)
        if storage_quota.would_exceed_deployment(used, total_size, cap):
            self._give_up(file_info, StorageLimitExceeded(
                "This deployment's storage limit would be exceeded",
                kind='deployment', used=used, cap=cap))

    def _give_up(self, file_info: dict, error: FileServiceError) -> None:
        """Roll back (letting go of _claim_room's locks), remove the file that got no row, raise."""
        self.db.rollback()
        self._remove_blobs([file_info['storage_path']])
        raise error

    def finalize_streaming_upload(self, file_info: dict, total_size: int, checksum: str,
                                  zk_key_version: Optional[int] = None,
                                  zk_enc_name: Optional[str] = None,
                                  zk_enc_mime: Optional[str] = None,
                                  zk_name_bi: Optional[str] = None,
                                  zk_name_bi_candidates: Optional[list] = None,
                                  replace_same_name: bool = False,
                                  rename_on_clash: bool = False,
                                  under_lock=None, with_row=None, may_replace=None,
                                  _name_retries: int = 2):
        """
        Finalize a streaming upload by creating the File database record.

        Args:
            file_info: File information dictionary from upload_file_streaming
            total_size: Total size of uploaded file in bytes
            checksum: SHA256 checksum of original file
            zk_key_version: for zero-knowledge vaults, the DEK epoch this file was
                encrypted under (stamped into File.encryption_metadata so a later read
                fetches the right wrapped DEK after a rotation). Defaults to the vault's
                current dek_version. Ignored for Standard vaults.
            zk_enc_name / zk_enc_mime / zk_name_bi: for zero-knowledge vaults the file
                name + MIME encrypted IN THE BROWSER under the vault DEK, plus the client
                blind index. Stored verbatim; the plaintext name columns stay NULL (the
                server never sees the name). Ignored for Standard vaults.
            replace_same_name: same-name policy = REPLACE. When True, any prior same-name
                file in the folder is deleted in the SAME transaction as this insert (so the
                two never coexist under the name unique index, and a rollback preserves the
                old file). The CALLER must pre-authorize replacement (the upload paths gate
                this on the principal's file.delete capability); when the principal cannot
                replace, pass False and a same-name clash surfaces as DuplicateNameError (409).
            may_replace: the ids of the files this write was told it may replace (an empty set: none). When any
                other file has the name, nothing is stored and NameTakenError names it. None: nothing was
                said, and whatever has the name is replaced, for programs that do not say.
            rename_on_clash: same-name policy = RENAME (Standard vaults; an anonymous drop, which
                may neither replace nor be refused). The stored name is decided HERE, under the vault
                row lock _claim_room takes, as the first free "name (2).ext" when the name is taken
                (free_name_in_folder): a same-name file finishing while this one was written is seen.
                Should the insert still meet a duplicate (a rename or a move does not take that
                lock), the written file is KEPT and the row tried again from the lock, under the next
                free name, up to _name_retries more times; only then is the file removed and
                DuplicateNameError raised. A clash never costs the caller the written file.
            under_lock: a caller's own step that must commit with the row, or not at all: called with no
                arguments right after _claim_room, under the locks it took (the vault's row last), in this
                transaction, and again on each retry of the row. It may lock rows that come after the vault's
                in that order (an upload link's row) and change them. When it raises, the transaction is
                rolled back, the new file removed, and its error raised.
            with_row: called with the new File row once it is in this transaction, for a row of the caller's that
                points at it, and again on each retry.

        The File it returns names in ``replaced`` the ids of the files that made way for it (made_way).

        Raises StorageLimitExceeded, the new file removed, when the vault's size limit or the
        deployment's storage limit has no room for it (_claim_room).
        """
        # Check file size
        max_size_bytes = settings.max_file_size_mb * 1024 * 1024
        if total_size > max_size_bytes:
            raise FileTooLargeError(
                f"File exceeds maximum size of {settings.max_file_size_mb}MB"
            )

        vault_obj = file_info['vault']
        is_zk = getattr(vault_obj, 'type', 'standard') == 'zero_knowledge'

        # Whether the vault and the deployment have room is decided here, under locks this transaction
        # holds until the row below commits, and not only by the caller before it.
        self._claim_room(file_info, total_size)
        if under_lock is not None:
            try:
                under_lock()
            except Exception:
                self.db.rollback()
                self._remove_blobs([file_info['storage_path']])
                raise

        # Rename-on-clash: the stored name is chosen now, under the vault's row lock, so a same-name
        # file that finished while this one was written (and waited for, or committed before, that
        # lock) is counted and this one steps aside to the next free name. In a vault whose files expire, one
        # that has is in no list any more, and gives it its name.
        stale_blobs: List[str] = []
        if rename_on_clash and not is_zk:
            # Always from the name as requested, so a retry numbers "a.bin" to "a (3).bin", never
            # "a (2).bin" to "a (2) (2).bin".
            asked = file_info.setdefault('requested_name', file_info['original_name'])
            if file_info.get('expires_at') is not None:
                stale_blobs = self._free_an_expired_name(file_info['vault_id'], file_info['folder_id'],
                                                         _name_match_filter(File, vault_obj, asked))
            chosen = self.free_name_in_folder(file_info['vault_id'], file_info['folder_id'], asked)
            if chosen != file_info['original_name']:
                file_info['original_name'] = chosen
                file_info['name'] = sanitize_filename(chosen)

        # The write said which files it may replace: any other one with the name stops it. Under the vault's row, which
        # every finish and every rename holds, and the files' own, for which a move waits; one moved here after this
        # look is refused by the unique index at the commit below.
        named = dict(filename=None if is_zk else file_info['original_name'], name_bi=zk_name_bi if is_zk else None,
                     name_bi_candidates=zk_name_bi_candidates if is_zk else None)
        if may_replace is not None:
            standing = self.files_in_the_way(vault_obj, file_info['vault_id'], file_info['folder_id'], may_replace,
                                             locked=True, **named)
            if standing:
                self._give_up(file_info, NameTakenError(standing))

        # Replace-on-clash: delete any prior same-name row BEFORE inserting the new one,
        # within this transaction (blobs removed only after a successful commit, below).
        went: List[str] = []
        if replace_same_name:
            stale_blobs = self._stage_same_name_replacement(
                vault_obj, file_info['vault_id'], file_info['folder_id'],
                actor=file_info.get('uploaded_by'), may_replace=may_replace, went=went, **named,
            )
        elif file_info.get('expires_at') is not None:
            # A vault whose files expire: one that has, and is not swept yet, does not refuse this one its name.
            names = [c for c in [zk_name_bi, *(zk_name_bi_candidates or [])] if isinstance(c, str)]
            stale_blobs += self._free_an_expired_name(
                file_info['vault_id'], file_info['folder_id'],
                File.name_bi.in_(names) if is_zk else _name_match_filter(File, vault_obj, file_info['original_name']))

        # Create file record
        from app.core.security import content_mac as _content_mac
        file = File(
            id=file_info['id'],
            # ZK: no plaintext name/MIME at rest — set below from the client blobs.
            name=None if is_zk else file_info['name'],
            original_name=None if is_zk else file_info['original_name'],
            vault_id=file_info['vault_id'],
            folder_id=file_info['folder_id'],
            size_bytes=total_size,
            mime_type=None if is_zk else file_info['mime_type'],
            checksum_sha256=checksum,
            # Keyed ETag tag; the plaintext checksum stays internal (integrity verification only).
            content_mac=_content_mac(file_info['id'], checksum),
            storage_path=file_info['storage_path'],
            is_encrypted=file_info['is_encrypted'],
            password_hash=file_info['password_hash'],
            expires_at=file_info['expires_at'],
            uploaded_by=file_info['uploaded_by']
        )

        if is_zk:
            # Tag the DEK epoch this ciphertext was encrypted under, so a read after a
            # rotation fetches the matching wrapped DEK (forward-only versioning). Non-secret
            # routing metadata. Absent => epoch 1 (legacy).
            version = zk_key_version if zk_key_version is not None else (getattr(vault_obj, 'dek_version', 1) or 1)
            file.encryption_metadata = {'key_version': int(version)}
            # Browser-encrypted name/MIME + client blind index. The server cannot read these.
            file.enc_name = zk_enc_name
            file.enc_mime = zk_enc_mime
            file.name_bi = zk_name_bi

        # Re-checked here, right before the insert. The check at claim time is separated from
        # this point by the entire blob assembly, and the ledger is not a database constraint --
        # only the primary key is, and it sees live rows only. Today a head-of-line block in the
        # single worker happens to serialise these, which is luck rather than design: moving
        # assembly off the event loop, or adding a worker, opens the window. One index probe.
        if getattr(file, "id", None) is not None and self._id_is_spent(file.id):
            raise ValueError("file id already in use")
        file_info['row_begun'] = True
        self.db.add(file)
        if with_row is not None:
            with_row(file)

        # Encrypt the filename/MIME at rest (Standard vaults) before persisting. No-op for ZK.
        _seal_named_object(file_info['vault'], file, is_file=True)
        # Seal the content checksum at rest for EVERY file (ZK + Standard): it is server-computed, so
        # unlike the name it is never a browser blob. content_mac (the ETag) was already stored above,
        # so nothing on the hot read path needs the plaintext checksum except the load event, which
        # restores it. Runs after _seal_named_object so a Standard file already has enc_name set.
        _seal_file_checksum(file)

        # Update vault statistics.
        #
        # In SQL, not in Python. `vault.total_size_bytes += total_size` reads the value this
        # session loaded, adds to it, and writes the whole number back -- so two uploads that
        # overlap both start from the same total and the second commit erases the first. The
        # arithmetic is lost, and the size limit with it, because the limit is checked against
        # exactly this counter: measured, six concurrent uploads put 144 MB into a 64 MB vault and
        # every one of them returned success. Sequentially the same uploads are refused correctly,
        # which is why it went unnoticed.
        #
        # Letting the database do the addition makes each increment atomic regardless of what any
        # session last read. The row lock _claim_room took before the limit check is what stops two
        # uploads both passing a check they would jointly fail; this is what stops the totals from
        # being wrong even when they legitimately both pass.
        vault = file_info['vault']
        self.db.query(Vault).filter(Vault.id == vault.id).update(
            {
                Vault.total_size_bytes: func.coalesce(Vault.total_size_bytes, 0) + total_size,
                Vault.file_count: func.coalesce(Vault.file_count, 0) + 1,
            },
            synchronize_session=False,
        )

        # The deadline was worked out when the upload started. If the owner has turned the vault's
        # expiry off since, this file must not keep it: turning expiry off took the deadline off
        # every file in the vault, and this one was not there yet. The UPDATE above holds the vault
        # row, which set_file_expiry locks before it changes anything, so this read sees any change
        # committed before it, and none can commit until this transaction ends.
        if file.expires_at is not None and file_expiry.expiry_is_off(
                self.db.query(Vault.expire_files_after_days)
                .filter(Vault.id == vault.id).scalar()):
            file.expires_at = None

        try:
            self.db.commit()
        except IntegrityError as e:
            # The (vault, folder, name_bi) unique index rejected the insert — a same-name
            # row already exists (a lost concurrent race, or a non-replacing principal hit a
            # clash that appeared after the open() pre-check). Roll back (the old file's row,
            # only marked-deleted in this txn, is restored intact) and remove just the new
            # blob already written during streaming, then surface a clean 409.
            #
            # Or the insert named a row that is gone (a foreign key): the folder, deleted while the
            # file was written, or the account the row names, deleted meanwhile -- the vault's row is
            # locked, so not the vault. Said as what it is, by the constraint the database names.
            #
            # Under rename_on_clash a duplicate keeps the written file: the chosen name was taken between
            # the pick and the insert (a rename or a move does not take the vault lock), so the row is
            # tried again, from the lock, under the next free name. The file is removed only when the
            # retries are spent.
            self.db.rollback()
            gone = _names_a_row_that_went(e)
            if not gone and rename_on_clash and _name_retries > 0:
                return self.finalize_streaming_upload(
                    file_info, total_size, checksum, zk_key_version=zk_key_version,
                    zk_enc_name=zk_enc_name, zk_enc_mime=zk_enc_mime, zk_name_bi=zk_name_bi,
                    zk_name_bi_candidates=zk_name_bi_candidates, replace_same_name=replace_same_name,
                    rename_on_clash=True, under_lock=under_lock, with_row=with_row, _name_retries=_name_retries - 1)
            self._remove_blobs([file_info['storage_path']])
            if gone:
                raise DestinationGoneError(_gone_by(e)) from None
            if may_replace is not None:
                raise NameTakenError(self.files_in_the_way(vault_obj, file_info['vault_id'], file_info['folder_id'],
                                                           may_replace, **named)) from None
            raise DuplicateNameError("A file with that name already exists in this folder.")
        except Exception:
            # The connection broke at the commit, which the database may have carried out all the same. Then the file is
            # stored, and everybody is told so: whoever sent it, the audit log, an upload link's owner.
            stored = self.db.get(File, file_info['id']) if self._names_the_file(file_info) else None
            if stored is None:
                raise
            file = stored
        # A refresh failure AFTER a successful commit is non-fatal — the row is already durable. Guard
        # it so finalize never raises past the commit: otherwise the exception would reach a caller's
        # except handler (e.g. /complete's orphan-blob cleanup) and destroy the just-committed blob,
        # leaving a live File row with no blob.
        try:
            self.db.refresh(file)
            # The counters were changed by the database rather than by this session, so its copy
            # of the vault row is stale. Refresh it too, or a later read in the same request
            # reports the value this session happened to load.
            self.db.refresh(vault)
        except Exception:
            pass
        # Commit succeeded: the prior same-name rows are gone, so it is now safe to remove
        # their on-disk blobs (deferred until here so a rollback never destroys the old file).
        self._remove_blobs(stale_blobs)

        file.replaced = tuple(went)
        return file
    
    def download_file(
        self,
        file_id: uuid.UUID,
        user: User,
        file_password: Optional[str] = None,
        allow_share: bool = False,
    ) -> Tuple[bytes, str, str]:
        """
        Download and decrypt a file.

        Args:
            file_id: File UUID
            user: User downloading file
            file_password: Optional file password
            allow_share: opt-in to an active whole-vault share claim on this file's
                vault (see PermissionService.get_vault_permissions). Set True ONLY by
                the web download endpoint; SFTP downloads keep the default (False) so
                a share claim grants nothing over SFTP.

        Returns:
            Tuple of (file_content, file_name, mime_type)
        """
        file, vault = self._resolve_download(file_id, user, file_password, allow_share)
        return self._open_stored_file(file, vault, file_id)

    def _resolve_download(
        self,
        file_id: uuid.UUID,
        user: User,
        file_password: Optional[str],
        allow_share: bool,
        view_only_ok: bool = False,
    ):
        """Authorize a download and return `(file, vault)`.

        Extracted so the whole-file and streaming entry points cannot diverge. Every check below
        is security-relevant and several are subtle; two copies of them is two places for one to be
        updated and the other forgotten.
        """
        file = self.db.query(File).filter(File.id == file_id).first()

        # An expired file is gone for every reader, whatever the sweep has got round to (web
        # download and preview, SFTP open, and copy/move, which read through here).
        if not file or file_expiry.is_expired(file):
            raise FileNotFoundError("File not found")

        # Check vault access
        self.permission_service.require_vault_permission(
            user, file.vault_id, VaultPermissionEnum.READ, allow_share=allow_share
        )

        # Defense-in-depth for the share path: a file/folder share grants READ on the vault but must
        # not download outside its subtree. The web download endpoint already stamps the recipient's
        # scope (via get_vault) and enforces require_file_scope before calling here; re-stamp + re-check
        # so this is self-protecting regardless of caller. No-op for a whole-vault share or a
        # non-scoped principal (require_file_scope short-circuits when scope_ids is None).
        if allow_share:
            share_vault = self.db.query(Vault).filter(Vault.id == file.vault_id).first()
            if share_vault is not None:
                self.permission_service.stamp_share_scope(user, share_vault)
            require_file_scope(self.db, user, file.vault_id, file_id)
            # View-only shares grant visibility but not download: the file may be in the visible scope
            # yet outside the downloadable scope.
            # A preview (view_only_ok) needs the PREVIEWABLE scope: a claim that allows downloads, or a
            # view-only claim whose share lets view-only recipients view files. A download needs the
            # DOWNLOADABLE scope.
            if view_only_ok:
                require_preview_scope(self.db, user, file.vault_id, file_id)
            else:
                require_download_scope(self.db, user, file.vault_id, file_id)

        # A secure room's vault marked read-only: people from outside view its files in the browser (view_only_ok, the
        # preview route alone), and every download, copy, chat send and SFTP read, which come through here too, is
        # refused. A preview sends the file to their browser, so it cannot stop them keeping what they see; the room's
        # page says so to whoever marks the vault.
        from app.core import rooms
        if not view_only_ok and rooms.download_refused(self.db, user, file.vault_id):
            from app.core.authorization import PermissionDeniedError
            raise PermissionDeniedError(rooms.PREVIEW_ONLY)

        # Check file password if set, under the vault password's attempt limit
        if file.password_hash:
            self._check_own_password("file", file, user, file_password)

        # Get vault for decryption
        vault = self.db.query(Vault).filter(Vault.id == file.vault_id).first()
        return file, vault

    def open_download_stream(
        self,
        file_id: uuid.UUID,
        user: User,
        file_password: Optional[str] = None,
        allow_share: bool = False,
        view_only_ok: bool = False,
    ):
        """The same download, opened for streaming instead of returned whole.

        Every authorization step is shared with :meth:`download_file`, which is the point of the
        arrangement: a second copy of the vault permission, share scope, download scope and
        per-file password checks would be a second place for one of them to drift.

        Returns a :class:`BoundedDownload`. The caller owns it and must close it.
        """
        file, vault = self._resolve_download(file_id, user, file_password, allow_share, view_only_ok=view_only_ok)
        return self._open_stored_file(file, vault, file_id, whole=False)

    def open_random_reader(
        self,
        file_id: uuid.UUID,
        user: User,
        file_password: Optional[str] = None,
    ):
        """Authorize a read and return something that answers arbitrary byte ranges.

        For SFTP, whose contract is "any offset, any order, any number of times". The download
        entry points serve a stream from beginning to end; this one serves a file a client will
        seek around in, and holds the same index the stream's walk already builds rather than the
        file itself.

        Shares :meth:`_resolve_download`, so the permission, scope and per-file password checks are
        the same ones the HTTP path runs -- `allow_share` is False, because a share claim confers
        nothing over SFTP.

        Returns a :class:`RandomAccessFile`. The caller owns it and must close it.
        """
        file, vault = self._resolve_download(file_id, user, file_password, allow_share=False)
        return self._open_random(file, vault, file_id)

    def _open_random(self, file, vault, file_id):
        from app.core.security import is_gcm_chunk_stream, GcmChunkStreamReader
        from app.services.download_stream import RandomAccessFile

        storage_path = self.storage_path / file.storage_path
        if not storage_path.exists():
            raise FileNotFoundError("The stored content of this file is missing.")

        if vault is not None and getattr(vault, 'type', 'standard') == 'zero_knowledge':
            # The blob is the client's ciphertext, stored verbatim, and the server holds no key for
            # it -- there are no records to index and nothing to decrypt. SFTP never reaches this
            # (it refuses any vault that is not standard), but this is a public method and the
            # sequential opener beside it makes the same check first. Failing here is better than
            # routing an attacker-chosen blob that happens to start with the format magic into a
            # reader that will try to authenticate it under the deployment key.
            raise FileServiceError("Zero-knowledge files cannot be read by range")

        handle = open(storage_path, 'rb')
        try:
            try:
                looks_like_gcm = is_gcm_chunk_stream(storage_path)
            except Exception as e:
                raise FileServiceError(f"Failed to read file: {e}")

            if looks_like_gcm:
                try:
                    reader = GcmChunkStreamReader(handle, file.vault_id, file.id)
                except Exception as e:
                    raise FileServiceError(f"Failed to decrypt file: {e}")

                if not reader.length_is_authenticated:
                    # The retained format has no terminal, so nothing signs its length. The
                    # whole-file read this replaces caught a truncation incidentally, by hashing
                    # everything and comparing; a reader that only decrypts what is asked for
                    # cannot. Comparing the walk's total against the recorded size restores that,
                    # and costs nothing. It is unauthenticated -- whoever can rewrite the blob can
                    # usually rewrite the row -- but it is what this format already had.
                    recorded = file.size_bytes or 0
                    if recorded and reader.total_length != recorded:
                        raise FileServiceError(
                            "Failed to read file: stored length does not match the record")

                return RandomAccessFile(handle, reader.read_range, reader.total_length,
                                        file.original_name)

            # Legacy Fernet keeps the whole-file behaviour. Its plaintext lengths are not derivable
            # from the framing -- padding hides up to sixteen bytes per token -- so an index cannot
            # be built without decrypting everything anyway. No writer produces this format, so the
            # exposure shrinks as those files are replaced and cannot grow.
            content, _name, _mime = self._open_stored_file(file, vault, file_id)
            handle.close()
            return RandomAccessFile.from_bytes(content, file.original_name)
        except Exception:
            handle.close()
            raise

    def _open_stored_file(self, file, vault, file_id, whole: bool = True):
        """Open the blob, pick a reader for its at-rest format, and describe what it will produce.

        With `whole`, the pieces are joined and the historical `(bytes, name, mime)` tuple comes
        back. Without, the caller receives the pieces and decides when to stop -- which is what
        makes a bounded response possible, and what lets the stored checksum be enforced with
        bytes still owed instead of after the last one has gone.
        """
        from app.core.security import EncryptionError, ObjectChangedDuringRead
        from app.services.download_stream import BoundedDownload, ChecksumMismatch

        storage_path = self.storage_path / file.storage_path

        if not storage_path.exists():
            raise FileNotFoundError("The stored content of this file is missing.")

        is_zk = bool(vault) and getattr(vault, 'type', 'standard') == 'zero_knowledge'
        # A ZK file's real MIME is client-encrypted (enc_mime); the server must never serve a
        # plaintext mime_type -- a legacy pre-seal row still holds one, which would leak through
        # the download Content-Type. Always a neutral type for ZK.
        mime = ('application/octet-stream' if is_zk
                else (file.mime_type or 'application/octet-stream'))

        handle = open(storage_path, 'rb')
        try:
            download = self._reader_for(handle, storage_path, file, is_zk, mime)
        except Exception:
            handle.close()
            raise

        if isinstance(file, File):           # not one a legal hold keeps, whose row is in the kept tables
            download.tell_a_deletion_from_damage(functools.partial(self._row_went, file.id, file.storage_path))
        if not whole:
            return download

        with download:
            try:
                content = b''.join(download.chunks())
            except ChecksumMismatch:
                raise FileServiceError("File integrity check failed")
            except ObjectChangedDuringRead as e:
                raise FileServiceError(f"Failed to read file: {e}")
            except EncryptionError as e:
                # Mid-stream decrypt failures used to be wrapped by this function, and callers --
                # the SFTP path among them -- were written against that. Streaming moved them out
                # of the try that used to catch them.
                raise FileServiceError(f"Failed to decrypt file: {e}")
        return content, download.name, download.mime_type

    def _row_went(self, file_id, storage_path) -> bool:
        """Whether no row names this stored file any more. Asked in a session of its own, for this one question: the
        caller's has let go of its connection by the time bytes are sent, or is closed. Not to be asked: no."""
        try:
            with Session(bind=self.db.get_bind()) as db:
                return db.query(File.id).filter(File.id == file_id, File.storage_path == storage_path).first() is None
        except Exception as e:  # noqa: BLE001 -- then it is said as what it looks like: damage
            safe_event('download.row-check.failed', e)
            return False

    def _reader_for(self, handle, storage_path, file, is_zk: bool, mime: str):
        """Auto-detect the at-rest format and return a reader for it.

         - AES-256-GCM chunked stream (MAGIC + version 0x10 or 0x20): the current formats. Every
           record's AAD binds this file's vault_id and file_id, so a blob swapped in from another
           file or vault fails to authenticate; 0x20 adds a terminal binding the record count and
           the total plaintext length, which is what makes the length below authenticated.
         - otherwise: the legacy global-key Fernet chunk stream (length-prefixed tokens, no magic).

        NB: the old whole-file AES-GCM writer (upload_file + EncryptedFileStorage) is never called,
        and its detector compared only header[:5] to a 9-byte magic so it never matched -- there
        are no such files to read.
        """
        from app.core.security import (
            is_gcm_chunk_stream, decrypt_chunk_stream, GcmChunkStreamReader,
            content_mac as _content_mac,
        )
        from app.services.download_stream import BoundedDownload, begun

        # The keyed ETag for this file. Stored on rows written since the column was added; derived
        # (same value) for a legacy row whose column is still NULL, so no row exposes its plaintext
        # checksum through the ETag and no backfill is needed.
        _etag_mac = file.content_mac or _content_mac(file.id, file.checksum_sha256)

        if is_zk:
            # The server stored the client's ciphertext verbatim and holds no key for it. There are
            # no records to walk, so the pieces are fixed-size windows, and the stored checksum --
            # which is over the CIPHERTEXT here, the codec being a passthrough -- is the only
            # integrity statement the server can make. Plaintext integrity stays the client's own
            # AEAD, unchanged.
            size = storage_path.stat().st_size

            def _raw_range(offset: int, length: int) -> bytes:
                """Bytes straight out of the stored blob, decrypting nothing.

                This is why zero-knowledge can answer a range at all. `_open_random` refuses the
                type outright, and rightly: it would build an authenticated reader over a blob the
                deployment holds no key for, and an attacker-chosen file beginning with the format
                magic would be handed to it. Nothing here constructs a reader. The server copies
                bytes it never interprets, which is what it already does for the whole file.

                Offsets mean the same thing to the client as to us: the response body IS the
                ciphertext, so a byte range names the same bytes at both ends. The client derives
                record boundaries from the stored length and decrypts what it asked for.

                Safe to seek because the two paths are mutually exclusive within one request: a
                ranged response never iterates the sequential generator above, and a sequential
                one never calls this.
                """
                if length <= 0 or offset < 0 or offset >= size:
                    return b''
                handle.seek(offset)
                return handle.read(min(length, size - offset))

            return BoundedDownload(
                handle, begun(_fixed_windows(handle)), size,
                file.original_name, mime, file.checksum_sha256,
                read_range=_raw_range, content_mac=_etag_mac)

        # The identification itself can fail, and it must be caught HERE: it used to return False
        # for an unreadable file, which silently routed a healthy object to the wrong reader and
        # called it damaged.
        try:
            looks_like_gcm = is_gcm_chunk_stream(storage_path)
        except Exception as e:
            raise FileServiceError(f"Failed to read file: {e}")

        if looks_like_gcm:
            try:
                reader = GcmChunkStreamReader(handle, file.vault_id, file.id)
            except FileServiceError:
                raise
            except Exception as e:
                # The walk settles truncation, a missing terminal, trailing bytes, a dropped record
                # and a substituted blob -- so this is where those now surface, before a response
                # body exists rather than after most of it has been sent.
                raise FileServiceError(f"Failed to decrypt file: {e}")
            reader.records_kept = 1             # a range goes out from its start to its end
            return BoundedDownload(
                handle, reader.records(), reader.total_length,
                file.original_name, mime, file.checksum_sha256,
                length_is_authenticated=reader.length_is_authenticated,
                content_mac=_etag_mac,
                # The same open handle and the same index the walk above already built, so a
                # ranged response costs no second authorization, no second open and no second
                # walk. The other two branches leave this None and are therefore not rangeable. Nor is a
                # file of the retained format whose length is not the one recorded: nothing signs its
                # length, and a range to the end of a file cut short would look like all there is. Sent
                # whole, its checksum says so.
                read_range=(reader.read_range if reader.length_is_authenticated
                            or reader.total_length == (file.size_bytes or 0) else None))

        # Legacy Fernet chunk stream. Already a generator; the only reason this path was ever
        # unbounded is that its caller joined the output. Its plaintext length is not derivable
        # without decrypting -- padding hides up to 16 bytes per token -- so the recorded size is
        # used, and it is not authenticated.
        try:
            pieces = begun(_fernet_pieces(handle, decrypt_chunk_stream))
        except Exception as e:
            raise FileServiceError(f"Failed to decrypt chunked file: {e}")
        return BoundedDownload(
            handle, pieces, file.size_bytes or 0,
            file.original_name, mime, file.checksum_sha256,
            content_mac=_etag_mac)
    
    def _at_once(self, deletion):
        """Carry a deletion out here, its bytes as well; returns what it returns."""
        while True:
            try:
                bytes_of_one = next(deletion)
            except StopIteration as done:
                return done.value
            self.db.rollback()          # the rows are committed: no transaction stands while the bytes go
            if bytes_of_one is not None:
                bytes_of_one()

    def delete_file(self, file_id: uuid.UUID, user: User, *, reason: str = "deleted", while_stands=None,
                    still_in=None):
        """Securely delete a file, all of it here (deletion_of_file). Not for the event loop."""
        self._at_once(self.deletion_of_file(file_id, user, reason=reason, while_stands=while_stands,
                                            still_in=still_in))

    def deletion_of_file(self, file_id: uuid.UUID, user: User, *, reason: str = "deleted", while_stands=None,
                         still_in=None, noted=False, gone_now=lambda: None, still_named=None):
        """
        Securely delete a file, in steps: a generator that first yields the writing of a note (a
        removal_notes.Noting), then deletes the row, commits, and yields the function that overwrites and removes the
        bytes, or None when a legal hold keeps them. Neither uses a database, and the second takes seconds for a large
        file: a gigabyte took ten, and with it on the event loop nobody was answered meanwhile. Whoever takes a step
        runs it, in a thread.

        Args:
            file_id: File UUID
            user: User deleting file
            reason: why, as a legal hold keeps it (``deleted``, or ``moved`` for a cross-vault move's
                source; app/core/kept_tables.py)
            while_stands: (vault id, file id) of the copy a move made of it. The file is deleted only while that copy
                stands, both decided in this one transaction, and DestinationGoneError says it did not: the vault it
                went to, or the copy, may be deleted at any moment after it is stored, and a look before the deletion
                would leave a gap between the two in which both files went.
            still_in: asked, once nobody can move the file any more, with the id of the folder it lies in then
                (None: the vault itself). A file for which it says no was moved away and is "not found".
            still_named: asked under the lock with the sealed name and the plain one of the file's row. A file for
                which it says no was renamed and stays: RenamedMeanwhileError.
            noted: the caller has noted this file with others.
            gone_now: called as soon as the row is gone, for whoever records it: whoever stops while the bytes go
                does not come back here.
        """
        from app.core.id_scope import id_in_scope
        from app.core.temp_scope import scope_ids
        file = self.db.query(File).filter(File.id == file_id).first()
        
        if not file:
            raise FileNotFoundError("File not found")
        
        # Check vault access
        self.permission_service.require_vault_permission(
            user, file.vault_id, VaultPermissionEnum.DELETE
        )
        if not noted:
            # Before any lock: the note waits for the disk. What is read above is read again under the locks, and the
            # stored path never changes.
            yield removal_notes.Noting(self._about_to_remove, [(file.id, file.storage_path)])
            file = self.db.query(File).filter(File.id == file_id).first()
            if not file:
                raise FileNotFoundError("File not found")
            self.permission_service.require_vault_permission(user, file.vault_id, VaultPermissionEnum.DELETE)

        # Lock the vault row and then the file row -- the order the expiry sweep and a same-name
        # replacement take them -- and read the file again under the lock. Until the lock is held,
        # either of them may delete this row and take its size off the vault's counters; taking it
        # off here as well would give the vault room under its size limit that it does not have.
        # So the size is taken off only by whoever deletes the row, and a row that went meanwhile
        # is not found.
        vault_id = file.vault_id
        self.db.query(Vault.id).filter(Vault.id == vault_id).with_for_update(key_share=True).first()
        locked = (self.db.query(File.size_bytes, File.storage_path, File.folder_id)
                  .filter(File.id == file_id).with_for_update().first())
        # It may also have been moved since it was looked up: out of the folder that is being deleted, or out of what
        # a limited credential reaches. Then it is no longer the file that was to go.
        if locked is None or (still_in is not None and not still_in(locked.folder_id)):
            raise FileNotFoundError("File not found")
        reach = scope_ids(user, vault_id)
        if reach is not None and not id_in_scope(reach, file_id, folder_ancestry(self.db, vault_id, locked.folder_id)):
            raise FileNotFoundError("File not found")
        if still_named is not None:
            self.db.refresh(file)           # the whole row, now that nobody can rename it: no name is read as a column
            if not still_named(file.enc_name, file.original_name):
                self.db.rollback()
                raise RenamedMeanwhileError("The file was renamed meanwhile")
        if while_stands is not None:
            # FOR KEY SHARE: whoever deletes the copy, its vault's deletion among them, waits for this transaction, or
            # this one waits for theirs and finds no copy. Not the copy's vault's row: a deletion of both vaults at once
            # may hold that one and wait for this file's vault, held here.
            copy_vault, copy_id = while_stands
            if (self.db.query(File.id).filter(File.id == copy_id)
                    .with_for_update(read=True, key_share=True).first()) is None:
                self.db.rollback()
                raise self._the_copy_went(copy_vault)

        # Update stats, delete the row, and COMMIT before touching the blob. An irreversible
        # secure_delete sequenced BEFORE the commit would, on a commit failure, leave a live row
        # pointing at a destroyed blob (every download then 500s with FileNotFoundError). Destroying
        # the blob AFTER a successful commit leaves at most a recoverable/GC-able orphan on failure
        # (mirrors the _remove_blobs-after-commit ordering in finalize_streaming_upload).
        self._adjust_vault_totals_by_id(vault_id, -(locked.size_bytes or 0), -1)
        kept_tables.mark_deletes(self.db, reason, user)
        self.db.delete(file)
        self.db.commit()
        gone_now()

        # Secure delete with overwrite, falling back to a manual overwrite -- unless a legal hold
        # keeps the file, which is asked here, before either.
        gone, kept, _ = self._what_no_hold_keeps([locked.storage_path])
        if kept:
            self._record_kept(kept)
        yield functools.partial(self._destroy, gone, fallback=True) if gone else None
        self._removed([locked.storage_path])

    def deletion_of_files(self, vault_id: uuid.UUID, file_ids: List[uuid.UUID], user: User, *,
                          gone_now=lambda file_id, name: None, still_allowed=lambda: None, goes_on=lambda: True):
        """Delete files of one vault, one after another: a generator as deletion_of_file, which yields one note for all
        of them and then the removal of each file's bytes. Each goes as it would alone, in a transaction of its own, so
        nobody waits for the vault longer than for one file: the same locks in the same order, and the same asked under
        them. A file that does not go stays as it is, and the others go all the same.

        Args:
            gone_now: called with a file's id and its name as soon as its row is gone, for whoever records it. What it
                raises ends the deletion: no further file goes without its record.
            still_allowed: asked before every file; raises once the one who asked for this is no longer let in. That
                refuses the whole of it while nothing is gone. Afterwards it ends there, and the others are ``later``:
                whoever asks again with them is refused then, and what is gone has been told.
            goes_on: asked before every file but the first: whether there is time for one more.

        Returns ``(gone, left, later)``: the ids of the files it deleted; for each that stayed or was not there, its id
        and why (``gone``: not in this vault, or not where the caller reaches; ``failed``: anything else); and the ids
        it did not get to.
        """
        gone, left = [], {}

        def went(file_id, name):
            gone.append(file_id)
            gone_now(file_id, name)
        files = [tuple(file) for file in self.db.query(File.id, File.storage_path).filter(
            File.id.in_(file_ids), File.vault_id == vault_id).all()]
        # One note for all of them. A file that is not deleted after all still has its row, and stays.
        if files:
            yield removal_notes.Noting(self._about_to_remove, files)
        later = []
        for position, file_id in enumerate(file_ids):
            if position and not goes_on():
                later = file_ids[position:]
                break
            try:
                refused = True
                still_allowed()
                refused = False
                file = self.db.query(File).filter(File.id == file_id, File.vault_id == vault_id,
                                                  file_expiry.live_clause()).first()
                if file is None:
                    raise FileNotFoundError("File not found")
                yield from self.deletion_of_file(
                    file_id, user, noted=True, gone_now=functools.partial(went, file_id, file.original_name))
            except FileNotFoundError:
                self.db.rollback()          # lets go of the vault's row
                left[file_id] = "gone"
            except Exception as e:  # noqa: BLE001 -- a lock that was not let go in time, a lost connection, anything
                self.db.rollback()
                if refused or isinstance(e, PermissionDeniedError):
                    if not gone:
                        raise
                    later = file_ids[position:]
                    break
                if file_id in gone:
                    raise
                safe_event('files-delete.file-failed', e, file=file_id, vault=vault_id)
                left[file_id] = "failed"
        if files:
            yield removal_notes.Noting(self._removed, {path for _file_id, path in files})
        return gone, left, later

    def delete_folder_tree(self, vault_id: uuid.UUID, folder_id: uuid.UUID,
                           user: User, *, still_allowed=None) -> "FolderDeletion":
        """Delete a folder with what is in it, all of it here (deletion_of_folder_tree). Not for the event loop. When
        the caller may no longer delete a later file, no further one is deleted and the outcome says so (``refused``),
        so that what is gone can be recorded."""
        outcome = None

        def so_far(now):
            nonlocal outcome
            outcome = now
        try:
            return self._at_once(self.deletion_of_folder_tree(vault_id, folder_id, user, so_far=so_far,
                                                              still_allowed=still_allowed))
        except PermissionDeniedError:
            if outcome is None:
                raise
        self.db.rollback()
        return outcome._replace(refused=True)

    def deletion_of_folder_tree(self, vault_id: uuid.UUID, folder_id: uuid.UUID, user: User, *,
                                so_far=lambda outcome: None, still_allowed=None):
        """A generator, as deletion_of_file: it yields one note, then the removal of each file's bytes, one after
        another, and returns a FolderDeletion. ``so_far`` is called with one as soon as a file's row is gone, for
        whoever stops part way and never gets the last one.

        Delete a folder, the folders under it and every file in them -- or, when a file cannot
        be deleted, stop and keep the folder.

        Deleting a folder row takes every file row in it along (files.folder_id cascades), and the
        cascade does none of what a file delete must: the file's stored bytes stay on disk and its
        size and count stay in the vault's counters. So the files go first, one at a time, through
        delete_file -- the vault row and then the file row locked, the size taken off by whoever
        deletes the row, the bytes destroyed after the commit. The first file that cannot be
        deleted stops it: that file, the files not reached yet and every folder are left as they
        are.

        Then the folders go, but only once they are locked and hold no file. A locked folder gains
        no file and no subfolder until this commits (a new row that names it waits for the lock),
        so a file uploaded or moved in while the files were being deleted is counted and keeps the
        folder, instead of going with it.

        Returns how many files were deleted, how many are still in the folder, and whether the
        folder was deleted. Raises FolderNotFoundError if the folder is not in the vault, and
        PermissionDeniedError, deleting no further file, if `user` may not delete one.
        `still_allowed` is asked before every file and before the folders: whether the one who asked
        for this is still let in at all. It returns whether they are, or raises.
        """
        def ask_again():
            if still_allowed is not None and not still_allowed():
                self.db.rollback()
                raise PermissionDeniedError("You may no longer delete this folder")

        self._refuse_a_fixed_folder(folder_id)
        tree = self._folder_tree_ids(vault_id, folder_id, lock=False)
        if not tree:
            raise FolderNotFoundError("Folder not found")
        files = (self.db.query(File.id, File.storage_path)
                 .filter(File.folder_id.in_(tree)).order_by(File.id).all())
        file_ids = [fid for fid, _path in files]
        # One note for all of them. A file that is not deleted after all still has its row, and stays.
        if files:
            yield removal_notes.Noting(self._about_to_remove, [tuple(file) for file in files])
        stored = {path for _fid, path in files}

        def lies_under_it(now):
            return str(folder_id) in folder_ancestry(self.db, vault_id, now)
        deleted = 0
        for position, fid in enumerate(file_ids):
            ask_again()
            try:
                for remove in self.deletion_of_file(fid, user, still_in=lies_under_it, noted=True):
                    so_far(FolderDeletion(deleted + 1, len(file_ids) - position - 1, False))
                    yield remove
            except FileNotFoundError:
                # Deleted meanwhile by someone else (the expiry sweep, another request), who took its
                # size off, or moved out of this folder, by itself or with a folder it lies in: it stays where it
                # is now. Nothing is owed for it; the rollback lets go of the vault row.
                self.db.rollback()
                continue
            except PermissionDeniedError:
                self.db.rollback()
                raise
            except Exception as e:  # noqa: BLE001
                # A row lock that was not let go in time, a lost connection, anything. The session
                # is rolled back (a failed statement leaves its transaction unusable) and nothing
                # more is deleted: this file and the ones after it stay, and so does every folder.
                self.db.rollback()
                safe_event('folder-delete.file-failed', e, file=fid, vault=vault_id)
                self._removed(stored)
                return FolderDeletion(deleted, len(file_ids) - position, False)
            deleted += 1
            so_far(FolderDeletion(deleted, len(file_ids) - position - 1, False))
        yield removal_notes.Noting(self._removed, stored)

        ask_again()
        try:
            # The vault row first, as every other writer takes it, then the folders from the top.
            self.db.query(Vault.id).filter(Vault.id == vault_id).with_for_update(key_share=True).first()
            tree = self._folder_tree_ids(vault_id, folder_id, lock=True)
            if not tree:
                # Deleted meanwhile by someone else: gone, as asked.
                self.db.rollback()
                return FolderDeletion(deleted, 0, True, by_another=True)
            left = self.db.query(File.id).filter(File.folder_id.in_(tree)).count()
            if left:
                self.db.rollback()
                return FolderDeletion(deleted, left, False)
            # A bulk delete, so the ORM's own cascade from Folder.files is not run either.
            kept_tables.mark_deletes(self.db, "deleted", user)
            self.db.query(Folder).filter(Folder.id.in_(tree)).delete(synchronize_session=False)
            self.db.commit()
        except Exception as e:  # noqa: BLE001
            # The files are gone, each accounted for; only the empty folders are left.
            self.db.rollback()
            safe_event('folder-delete.folders-failed', e, vault=vault_id)
            return FolderDeletion(deleted, 0, False)
        return FolderDeletion(deleted, 0, True)

    def delete_folder_tree_if_empty(self, vault_id, folder_id, user: User, *, reason: str = "deleted") -> bool:
        """Delete a folder and the folders under it when none of them holds a file, as delete_folder_tree deletes
        its folders: the vault row first, then each level locked before the next is read, then the files counted. A
        locked folder gains no file and no subfolder until this commits, so a file put in meanwhile keeps the tree.
        Deletes no file. Returns whether the folder is gone (deleted meanwhile counts); ``reason`` is what a legal
        hold records for the folders (app/core/kept_tables.py). Commits, or rolls back when the tree is kept."""
        self.permission_service.require_vault_permission(user, vault_id, VaultPermissionEnum.DELETE)
        self._refuse_a_fixed_folder(folder_id)
        self.db.query(Vault.id).filter(Vault.id == vault_id).with_for_update(key_share=True).first()
        tree = self._folder_tree_ids(vault_id, folder_id, lock=True)
        if not tree:
            self.db.rollback()
            return True
        if self.db.query(File.id).filter(File.folder_id.in_(tree)).first() is not None:
            self.db.rollback()
            return False
        kept_tables.mark_deletes(self.db, reason, user)
        self.db.query(Folder).filter(Folder.id.in_(tree)).delete(synchronize_session=False)
        self.db.commit()
        return True

    def _folder_tree_ids(self, vault_id, folder_id, *, lock: bool) -> list:
        """The ids of a folder and of every folder under it, the folder first; empty when the folder
        is not in the vault.

        With `lock`, each level is locked FOR UPDATE before the next is read, so the tree read is
        the tree that stays: no folder can be added under a locked one (the new row's reference
        waits for the lock), and none can be moved out (the move updates its own row, locked too).
        """
        def rows(q):
            return q.with_for_update().all() if lock else q.all()

        if not rows(self.db.query(Folder.id).filter(Folder.id == folder_id,
                                                    Folder.vault_id == vault_id)):
            return []
        ids, level = [folder_id], [folder_id]
        seen = {folder_id}
        while level:
            level = [cid for (cid,) in rows(
                self.db.query(Folder.id).filter(Folder.vault_id == vault_id,
                                                Folder.parent_folder_id.in_(level))
                .order_by(Folder.id))
                if cid not in seen]
            seen.update(level)
            ids.extend(level)
        return ids

    def rename_file(self, file_id: uuid.UUID, new_name: str, user: User,
                    vault_id: Optional[uuid.UUID] = None, *,
                    zk_enc_name: Optional[str] = None,
                    zk_name_bi: Optional[str] = None,
                    zk_name_bi_candidates: Optional[list] = None,
                    zk_name_key_version: Optional[int] = None,
                    replace_same_name: bool = False, may_replace=None,
                    still_to_remove: Optional[List[str]] = None):
        """
        Rename a file or folder.

        Args:
            file_id: File or Folder UUID
            new_name: New plaintext name (Standard vaults; None for zero-knowledge)
            user: User renaming the file
            zk_enc_name / zk_name_bi / zk_name_key_version: for ZERO-KNOWLEDGE vaults the new
                name is encrypted IN THE BROWSER under the vault DEK; the server stores the
                opaque blob + client blind index (+ epoch for folders) and the plaintext name
                column stays NULL. The server never sees the new name.
            replace_same_name: a file of a Standard vault takes the place of the one that has the
                new name in its folder: that row is deleted in the transaction the rename commits
                in, and its bytes only after, so the name always has one of the two files behind
                it. The CALLER must have checked that the principal may delete it.
            may_replace: the ids of the files the caller looked at for that, before the vault's row was held here: any
                other file that has the name by now stays, and the rename is refused. None of them there any more:
                an ordinary rename.
                The answer names in ``replaced`` the ids of those that made way.
            still_to_remove: a list, from a caller on the event loop. A file that made way for the name is not
                removed here, which takes seconds for a large one: its stored path is put in the list once the rename
                is committed, for removal_of. Never read when this raises.

        Raises:
            FileNotFoundError: If file/folder doesn't exist
            ValueError: If the vault does not take the new name (app/core/item_names.py) or it already exists
        """
        # Resolve the target (file first, then folder) and the cross-vault guard up front,
        # so we can branch on vault type before any plaintext-name validation (which can't
        # run for zero-knowledge renames — the server never receives the plaintext name).
        file = self.db.query(File).filter(File.id == file_id).first()
        if file_expiry.is_expired(file):
            # An expired file is gone here too, as on every read path.
            raise FileNotFoundError("File or folder not found. It may have been deleted.")
        folder = None if file else self.db.query(Folder).filter(Folder.id == file_id).first()
        if not file and not folder:
            raise FileNotFoundError("File or folder not found. It may have been deleted.")
        target = file or folder
        if vault_id is not None and target.vault_id != vault_id:
            raise FileNotFoundError("File or folder not found. It may have been deleted.")
        self.permission_service.require_vault_permission(
            user, target.vault_id, VaultPermissionEnum.WRITE
        )
        if folder is not None:
            self._refuse_a_fixed_folder(folder.id)
        # From here to the commit the vault's row is held, as by whatever stores, replaces or deletes a file: of two
        # renames at once, the second looks when the first is done. Each found the name free otherwise, and a file and a
        # folder of one name were left. The row of the file or folder comes after it, held and read again: it may have
        # been moved, which takes that row alone, or deleted while this one waited.
        self.db.query(Vault.id).filter(Vault.id == target.vault_id).with_for_update(key_share=True).first()
        try:
            self.db.refresh(target, with_for_update={"key_share": True})
        except InvalidRequestError:
            raise FileNotFoundError("File or folder not found. It may have been deleted.") from None
        fvault = self.db.query(Vault).filter(Vault.id == target.vault_id).first()

        # Zero-knowledge rename: store the browser-encrypted name + blind index; the server
        # validates nothing about the name (the browser did) and learns nothing about it.
        if getattr(fvault, 'type', 'standard') == 'zero_knowledge':
            if not zk_enc_name or not zk_name_bi:
                raise ValueError("A zero-knowledge rename requires an encrypted name (enc_name + name_bi).")
            if folder is not None:
                # Match every epoch's candidate, not just the current one: a folder sealed
                # before a rotation carries an old-epoch index the single value would miss, so a
                # rename INTO its name would go undetected and create a second folder with the same
                # visible name. Superset of the single value; absent falls back to it.
                _cand = [c for c in dict.fromkeys(zk_name_bi_candidates or []) if isinstance(c, str)]
                _fmatch = Folder.name_bi.in_(_cand) if _cand else (Folder.name_bi == zk_name_bi)
                clash = self.db.query(Folder).filter(and_(
                    Folder.vault_id == folder.vault_id,
                    Folder.parent_folder_id == folder.parent_folder_id,
                    _fmatch,
                    Folder.id != file_id,
                )).first()
                if clash:
                    raise ValueError("A folder with that name already exists in this location")
                folder.enc_name = zk_enc_name
                folder.name_bi = zk_name_bi
                folder.name_key_version = int(zk_name_key_version) if zk_name_key_version else (folder.name_key_version or 1)
                folder.name = None
                folder.updated_at = datetime.now(timezone.utc)
                self.db.commit()
                return {'old_name': None, 'new_name': None, 'file_type': 'folder'}
            _candf = [c for c in dict.fromkeys(zk_name_bi_candidates or []) if isinstance(c, str)]
            _fimatch = File.name_bi.in_(_candf) if _candf else (File.name_bi == zk_name_bi)
            clash = self.db.query(File).filter(and_(
                File.vault_id == file.vault_id,
                File.folder_id == file.folder_id,
                _fimatch,
                File.id != file_id,
                file_expiry.live_clause(),
            )).first()
            if clash:
                raise ValueError("A file with that name already exists in this location")
            expired_blobs = self._free_an_expired_name(file.vault_id, file.folder_id, _fimatch)
            # A file's name epoch follows its CONTENT epoch (encryption_metadata.key_version),
            # which a rename never changes — so we only swap the name blob + blind index.
            file.enc_name = zk_enc_name
            file.name_bi = zk_name_bi
            file.name = None
            file.original_name = None
            file.modified_by = user.id
            file.updated_at = datetime.now(timezone.utc)
            self.db.commit()
            self._remove_now_or_later(expired_blobs, still_to_remove)
            return {'old_name': None, 'new_name': None, 'file_type': 'file'}

        # ---- Standard / legacy plaintext rename ----
        # The rule every way a name comes in follows (app/core/item_names.py): whatever an upload takes, a
        # rename takes, or a program that uploads under another name and renames would lose the file.
        new_name = name_as_kept(self.db, target.vault_id,
                                folder.parent_folder_id if folder is not None else file.folder_id, new_name)
        refused = item_names.refusal(new_name)
        if refused is not None:
            raise ValueError(refused)

        # One name in one place is one path over SFTP, so a file is not given a folder's name, nor a folder a file's:
        # both would be there, and a program would see the folder and read the file. A pair that is there already stays
        # as it is: either can be renamed, and a file of it saved or replaced.
        taken = f"A file or folder named '{new_name}' already exists in this location"
        if replace_same_name and may_replace is not None:
            there = set(self.files_in_the_way(fvault, file.vault_id, file.folder_id, frozenset({file.id}),
                                              filename=new_name)) - {file.id}
            if there - may_replace:
                raise ValueError(taken)
            replace_same_name = bool(there)
        if new_name != (folder.name if folder is not None else file.original_name) and not replace_same_name:
            if folder is not None:
                other = self.db.query(File.id).filter(File.vault_id == folder.vault_id,
                                                      File.folder_id == folder.parent_folder_id,
                                                      _name_match_filter(File, fvault, new_name),
                                                      file_expiry.live_clause()).first()
            else:
                other = self.db.query(Folder.id).filter(Folder.vault_id == file.vault_id,
                                                        Folder.parent_folder_id == file.folder_id,
                                                        _name_match_filter(Folder, fvault, new_name)).first()
            if other is not None:
                raise ValueError(taken)

        # Renaming a folder (target resolved + access checked above).
        if not file:
            existing_folder = self.db.query(Folder).filter(
                and_(
                    Folder.vault_id == folder.vault_id,
                    Folder.parent_folder_id == folder.parent_folder_id,
                    _name_match_filter(Folder, fvault, new_name),
                    Folder.id != file_id
                )
            ).first()

            if existing_folder:
                raise ValueError(f"A folder named '{new_name}' already exists in this location")

            old_name = folder.name
            folder.name = new_name
            folder.updated_at = datetime.now(timezone.utc)
            # Re-encrypt the new name at rest (Standard vaults).
            _seal_named_object(fvault, folder, is_file=False)
            self.db.commit()                     # and then no look at the row: it may be deleted from here on

            return {
                'old_name': old_name,
                'new_name': new_name,
                'file_type': 'folder'
            }

        # Renaming a file (target resolved + access checked above).
        # Check if new name already exists in the same folder
        existing_file = self.db.query(File).filter(
            and_(
                File.vault_id == file.vault_id,
                File.folder_id == file.folder_id,
                _name_match_filter(File, fvault, new_name),
                File.id != file_id,  # Exclude current file
                file_expiry.live_clause()
            )
        ).first()

        if existing_file and not replace_same_name:
            raise ValueError(taken)

        # An in-flight upload has no committed File row yet, so the clash query above cannot see
        # it; consult the ephemeral marker so a rename cannot land on a name a live upload is
        # about to take. Best-effort: with Redis down holder() returns SKIPPED and the rename
        # proceeds (fail open) -- an outage never blocks a rename. A miss/None means the name is
        # free. (No committed row is clobbered either way; this closes the in-flight window.)
        from app.core import upload_marker as _um
        if isinstance(_um.holder(file.vault_id, file.folder_id, new_name), str):
            raise ValueError(f"A file named '{new_name}' is currently being uploaded in this location")

        # The file that has the name goes in this transaction: vault row first, then the file rows, as every
        # replacement and deletion locks them, and then this file's own row, which one of those may have deleted
        # meanwhile. A failure from here on leaves both files as they were.
        replaced_blobs: List[str] = []
        went: List[str] = []
        if replace_same_name:
            replaced_blobs = self._stage_same_name_replacement(
                fvault, file.vault_id, file.folder_id, filename=new_name, actor=user, but_not=file_id,
                may_replace=may_replace, went=went)
            if self.db.query(File.id).filter(File.id == file_id).with_for_update().first() is None:
                self.db.rollback()
                raise FileNotFoundError("File or folder not found. It may have been deleted.")
        else:
            replaced_blobs = self._free_an_expired_name(file.vault_id, file.folder_id,
                                                        _name_match_filter(File, fvault, new_name))

        # Capture the kind BEFORE sealing nulls the in-memory mime_type.
        is_folder_kind = (file.mime_type == 'folder')
        old_name = file.original_name

        # Update database record
        file.original_name = new_name
        file.modified_by = user.id

        # NOTE: the on-disk blob is named purely by the file UUID (no extension), so a
        # metadata rename does NOT touch the filesystem — and must NOT write the new
        # name's extension into storage_path, which is stored in cleartext at rest. The
        # extension is recoverable from the sealed enc_name/enc_mime at read time, so it
        # never needs to leak into the path. (Older rows whose storage_path already has an
        # extension keep working; we just stop adding one.)

        # Re-encrypt name/MIME at rest (Standard vaults) for the new name.
        _seal_named_object(fvault, file, is_file=True)
        self.db.commit()                         # and then no look at the row: it may be deleted from here on
        self._remove_now_or_later(replaced_blobs, still_to_remove)     # after the commit, as an upload's

        return {
            'old_name': old_name,
            'new_name': new_name,
            'file_type': 'folder' if is_folder_kind else 'file',
            'replaced': tuple(went),
        }
    
    # What _delete_expired_rows needs of each row.
    _EXPIRED_ROW = (File.id, File.vault_id, File.size_bytes, File.storage_path, File.expires_at)

    def _delete_expired_rows(self, rows, now) -> None:
        """Delete expired files (``rows``, _EXPIRED_ROW each, locked by the caller after their vaults' rows) in the
        caller's transaction: the counters, the rows, and one ``file_expired`` audit row for each. The caller commits,
        and destroys the stored bytes only then."""
        from app.services.audit_logger import AuditLogger
        per_vault = {}
        for r in rows:
            size, count = per_vault.get(r.vault_id, (0, 0))
            per_vault[r.vault_id] = (size + (r.size_bytes or 0), count + 1)
        for vault_id, (size, count) in per_vault.items():
            self._adjust_vault_totals_by_id(vault_id, -size, -count)
        kept_tables.mark_deletes(self.db, "expired")
        self.db.query(File).filter(File.id.in_([r.id for r in rows])).delete(
            synchronize_session=False)
        # Which of them a legal hold kept: the database's trigger copied them into held_files in
        # this transaction (app/core/kept_tables.py). For users they are gone all the same.
        held = kept_tables.kept_ids(self.db, [r.id for r in rows])
        audit = AuditLogger(self.db)
        for r in rows:
            # Built, not logged: log_action commits on its own, and the audit rows and the
            # deletions must commit together or not at all. The row carries no name.
            details = {'vault_id': str(r.vault_id), 'expires_at': r.expires_at.isoformat()}
            if str(r.id) in held:
                details['held_by_case'] = True
            self.db.add(audit.build_row(
                action='file_expired', status='success', resource_type='file',
                resource_id=str(r.id), timestamp=now, details=details,
            ))

    def _free_an_expired_name(self, vault_id, folder_id, match) -> List[str]:
        """Delete, in the caller's transaction, the expired files that still hold the name ``match`` finds in this
        folder, and return their stored files, to be removed after the commit. The sweep comes once a minute; until
        then such a file is in no listing and cannot be deleted, yet a rename to its name was told that the name
        exists. As the sweep does it: only where expiry is enforced and the vault's is on, the vault's row before the
        file's."""
        if not file_expiry.enforcement_enabled():
            return []
        now = file_expiry.utc_now()
        due = (File.vault_id == vault_id, File.folder_id == folder_id, match, file_expiry.expired_clause(now))
        if self.db.query(File.id).filter(*due).first() is None:
            return []
        if (self.db.query(Vault.id).filter(Vault.id == vault_id, file_expiry.vault_expiry_on())
                .with_for_update(key_share=True).first()) is None:
            return []
        rows = self.db.query(*self._EXPIRED_ROW).filter(*due).with_for_update(of=File).all()
        if rows:
            self._delete_expired_rows(rows, now)
            self._about_to_remove([(r.id, r.storage_path) for r in rows])
        return [r.storage_path for r in rows]

    def cleanup_expired_files(self, batch_size: int = 200,
                              now: Optional[datetime] = None) -> List[dict]:
        """Delete one batch of files whose retention has run out, and return what was deleted:
        ``[{'file_id': ..., 'vault_id': ...}]``, empty when nothing is due.

        A file's retention is its vault's "expire files after" setting (an upload link's retention
        is the same setting on the link's vault), stamped on the row at upload as ``expires_at`` --
        UTC, without a time zone, so it is compared with a naive UTC "now" (file_expiry.utc_now).

        Only vaults whose expiry is on are swept. Turning expiry off takes the deadlines off the
        vault's files, but an earlier version did not, and such a leftover must not delete a file.

        One transaction, which waits on another only where the database's rule for a deleted file does: for a
        conversation whose message points at the file, while a hold's approval or undo, or the purge of kept
        messages, holds it (a short wait; app/core/kept_tables.py):

        * Lock order is the vault row, then the file row, as on every other path that deletes a
          file (delete_file, same-name replacement, upload completion), so the sweep cannot
          deadlock with them. Both locks are taken SKIP LOCKED: a vault or file someone else holds
          is left for the next run, so two sweepers never delete, or audit, the same file twice.
        * Each vault's size and file counters drop by exactly what left it. The storage-allocation
          ledger is untouched: it funds the vault's size limit, not its contents.
        * The rows are deleted. What points at a file goes with it through its foreign key -- a
          file share and a public file link cascade, a chunked-upload session's reference is
          cleared -- and the database trigger retires the id, as it does for any deleted file.
          Folders are left as they are; expiry applies to files.
        * One ``file_expired`` audit row per file, carrying the vault id and never the name.

        The stored bytes are destroyed only after the commit, as delete_file does: an overwrite
        before a commit that then failed would leave live rows pointing at destroyed blobs. A blob
        that cannot be removed is logged and left as an orphan. A zero-knowledge file's blob is the
        client's ciphertext and is removed the same way.

        Does not consult ENFORCE_FILE_EXPIRY; the caller decides whether to sweep. A database error
        rolls the batch back and is raised for the caller to log."""
        now = file_expiry.as_stored_utc(now) if now is not None else file_expiry.utc_now()
        batch_size = max(1, int(batch_size))
        try:
            # Which vaults have something due. Read without a lock; the files are re-selected
            # under lock below, so one that stopped being due (or was deleted) in between is skipped.
            # Only vaults whose expiry is on: a deadline left in a vault whose expiry is off (an
            # earlier version wrote them) is never acted on.
            expiring_vaults = select(Vault.id).where(file_expiry.vault_expiry_on())
            due_vaults = [vid for (vid,) in self.db.query(File.vault_id)
                          .filter(file_expiry.expired_clause(now),
                                  File.vault_id.in_(expiring_vaults))
                          .distinct().limit(batch_size).all()]
            if not due_vaults:
                self.db.rollback()
                return []
            # FOR NO KEY UPDATE, the strength of the counter UPDATE below: it does not block a new
            # row that merely references the vault. Expiry is checked again under the lock, so a
            # vault whose owner turned expiry off since the read above is left alone.
            held = [vid for (vid,) in self.db.query(Vault.id)
                    .filter(Vault.id.in_(due_vaults), file_expiry.vault_expiry_on())
                    .order_by(Vault.id)
                    .with_for_update(key_share=True, skip_locked=True).all()]
            rows = []
            if held:
                rows = (self.db.query(*self._EXPIRED_ROW)
                        .filter(file_expiry.expired_clause(now), File.vault_id.in_(held))
                        .order_by(File.expires_at, File.id)
                        .limit(batch_size)
                        .with_for_update(of=File, skip_locked=True).all())
            if not rows:
                self.db.rollback()
                return []

            self._delete_expired_rows(rows, now)
            self._about_to_remove([(r.id, r.storage_path) for r in rows])
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

        # Rows are durably gone; now securely destroy the blobs (best-effort -- an orphan blob is
        # recoverable, a dangling row is not), except those a legal hold keeps. secure_delete
        # overwrites in bounded 1 MB chunks (+ fsync), so a large blob cannot spike memory.
        self._destroy_blobs([r.storage_path for r in rows], path='expiry')
        return [{'file_id': r.id, 'vault_id': r.vault_id} for r in rows]
    
    # ---- Move / Copy (files + folders) --------------------------------------------------------
    # Semantics (Phase E, Standard vaults + within-vault):
    #   * A within-vault MOVE is a cheap reparent. The at-rest AAD is bound to (vault_id, id) and the
    #     folder is not part of it, so relocating within one vault needs no re-encryption (this is the
    #     one case _guard_no_cross_vault_move explicitly permits).
    #   * A COPY always creates a NEW id, so it re-encrypts (new AAD). A CROSS-vault move/copy also
    #     re-encrypts (new vault_id). Re-encryption reuses the tested download-decrypt and
    #     streaming-upload-encrypt paths — no bespoke crypto lives here.
    #   * Zero-knowledge vaults hold client ciphertext the server cannot re-encrypt, so a COPY or any
    #     CROSS-vault operation involving a ZK vault is refused. A within-ZK MOVE (reparent) is fine.
    #   * Cross-vault FOLDER move/copy is deferred (a folder tree spanning vaults would re-encrypt
    #     every descendant); the endpoints return a clean error pointing the caller at file-level ops.
    _COPY_MAX_ITEMS = 1000  # guard a recursive folder copy against an unbounded tree

    def _refuse_a_fixed_folder(self, folder_id) -> None:
        """Refuse (PermissionDeniedError) a rename, a move or a delete of a fixed folder of a main vault (Shared,
        Downloads: app/core/default_vault.py), from the web and over SFTP alike."""
        from app.core import default_vault
        why = default_vault.refusal_for_folder(self.db, folder_id)
        if why:
            raise PermissionDeniedError(why)

    def _require_standard(self, vault, role: str) -> None:
        if getattr(vault, 'type', 'standard') != 'standard':
            raise FileServiceError(
                f"This operation is not supported for zero-knowledge vaults ({role})."
            )

    def _dest_folder_or_raise(self, dest_vault_id, dest_folder_id):
        """Resolve a destination folder id and prove it belongs to the destination vault."""
        if dest_folder_id is None:
            return None
        folder = self.db.query(Folder).filter(Folder.id == dest_folder_id).first()
        if not folder or folder.vault_id != dest_vault_id:
            raise FolderNotFoundError("Destination folder not found in the destination vault")
        return folder

    def _assert_not_into_self_or_descendant(self, folder_id, candidate_parent_id):
        """Refuse to move/copy a folder into itself or one of its own descendants (a cycle)."""
        if candidate_parent_id is None:
            return
        if str(candidate_parent_id) == str(folder_id):
            raise FileServiceError("Cannot move or copy a folder into itself.")
        seen = 0

        def lies_in(an_id):         # as the row is now, not as this session read it before
            return self.db.query(Folder.id, Folder.parent_folder_id).filter(Folder.id == an_id).first()
        node = lies_in(candidate_parent_id)
        while node is not None:
            if str(node.id) == str(folder_id):
                raise FileServiceError("Cannot move or copy a folder into one of its own subfolders.")
            seen += 1
            if seen > self._COPY_MAX_ITEMS:  # defence against a pre-existing cycle in the data
                raise FileServiceError("Folder hierarchy too deep to move or copy safely.")
            node = lies_in(node.parent_folder_id) if node.parent_folder_id else None

    def _refuse_a_copy_without_room(self, dest_vault_id, add_bytes: int, *, largest: Optional[int] = None,
                                    user=None, stored_credit: int = 0) -> None:
        """Refuse, before anything of it is written, a copy of ``add_bytes`` into ``dest_vault_id`` that the
        destination vault's size limit, the deployment's storage limit or the free space the storage volume keeps
        (app/core/free_space.py) has no room for; or that the destination vault's owner's limits refuse
        (app/core/account_limits.py): a file larger than their file size (``largest``: the largest file copied,
        ``add_bytes`` when not given), or more than their storage limit leaves their vaults room for. ``user``: who
        copies, for the words. ``stored_credit``: bytes that leave the owner's vaults as these arrive (a move between
        two of their vaults), not counted twice. Finalize asks them all again as each file's row is written."""
        dest_vault = self.db.query(Vault).filter(Vault.id == dest_vault_id).first()
        if (dest_vault is not None and dest_vault.size_limit
                and (dest_vault.total_size_bytes or 0) + add_bytes > dest_vault.size_limit):
            raise FileTooLargeError(_COPY_REFUSALS['vault'])
        from app.core import rooms
        short = rooms.storage_short(self.db, dest_vault, add_bytes, credit=stored_credit)
        if short is not None:
            raise _room_refusal(short)
        if dest_vault is not None and getattr(dest_vault, 'owner_id', None) is not None:
            self._refuse_over_the_owners_limits(dest_vault, add_bytes, add_bytes if largest is None else largest,
                                                user, stored_credit=stored_credit)
        exceeds, _used, _cap = would_exceed_deployment_storage(self.db, add_bytes)
        if exceeds:
            raise FileTooLargeError(_COPY_REFUSALS['deployment'])
        from app.core import free_space
        short = free_space.short_of(add_bytes, self.storage_path)
        if short is not None:
            raise _disk_refusal(short)

    def _refuse_over_the_owners_limits(self, vault, add_bytes: int, largest: int, user, *,
                                       stored_credit: int = 0) -> None:
        """The early answer of _refuse_a_copy_without_room for ``vault``'s owner's limits, read without a turn:
        StorageLimitExceeded ('file_size' or 'account', as _claim_room raises them) when the largest file is over
        the owner's file size, or ``add_bytes`` more than the owner's storage limit leaves their vaults room for."""
        from app.core import account_limits
        owner = self.db.query(User).filter(User.id == vault.owner_id).first()
        if owner is None:
            return
        limits = account_limits.effective_limits(self.db, owner,
                                                 exempt=account_limits.exempt_where_they_sign_in(owner))
        own = account_limits.told_as_owner(user, owner)
        if largest > limits.file_size_bytes:
            raise StorageLimitExceeded(account_limits.file_size_refusal(largest, limits.file_size_bytes, own=own),
                                       kind='file_size', used=largest, cap=limits.file_size_bytes)
        if limits.stored_limit is not None and add_bytes > 0:
            owned, given = account_limits.owned_room(self.db, owner.id)
            room = int(limits.stored_limit) + given
            owned = max(0, owned - int(stored_credit or 0))
            if owned + add_bytes > room:
                raise StorageLimitExceeded(account_limits.storage_refusal(owned, room, add_bytes, own=own),
                                           kind='account', used=owned, cap=room)

    def _the_copy_went(self, vault_id) -> DestinationGoneError:
        """What to say of a copy that is not there any more: its vault was deleted, or the copy alone was."""
        return DestinationGoneError('vault' if vault_is_gone(self.db, vault_id) else 'copy')

    def _stream_copy_file_record(self, source_file, user, dest_vault_id, dest_folder_id, **how):
        """_copy_file_record, with a vault deleted under it said as that, wherever the copy stood by then: its file or
        its row was gone, and the person was told of an internal error."""
        return said_when_its_vault_went(self.db, dest_vault_id)(self._copy_file_record)(
            source_file, user, dest_vault_id, dest_folder_id, **how)

    def _copy_file_record(self, source_file, user, dest_vault_id, dest_folder_id, *,
                          source_file_password=None, replace_same_name=False, moving_within_owner=False,
                          may_replace=None):
        """Re-encrypt one file's content + name into dest as a NEW file; returns the new File.

        Content is read through open_download_stream (decrypts under the deployment key + the source
        AAD) and written through upload_file_streaming (re-encrypts under the deployment key + the
        NEW (dest_vault_id, new file_id) AAD). Name/MIME (decrypted in-memory on load for a Standard
        vault) are handed to the upload path, which re-seals them for the destination. The caller has
        already resolved vaults and checked ZK and the destination folder.
        """
        import hashlib
        # A secure room's files stay in the room: copied or moved only between vaults of the same room, and there as
        # the room's two marks allow (rooms.copy_refusal: internal-only, read-only for people from outside). Bringing a
        # file into a room is allowed (the person chose to put it there).
        # A copy within one vault reaches nobody new: nothing more is read for it (a folder's copy comes here for each
        # of its files).
        same_vault = str(dest_vault_id) == str(source_file.vault_id)
        src_room = self.db.query(Vault.room_id).filter(Vault.id == source_file.vault_id).scalar()
        if src_room is not None and not same_vault:
            from app.core import rooms
            from app.core.authorization import PermissionDeniedError
            dest = self.db.query(Vault).filter(Vault.id == dest_vault_id).first()
            if dest is None or dest.room_id != src_room:
                raise PermissionDeniedError(rooms.STAYS_IN_ROOM)
            why = rooms.copy_refusal(self.db, user,
                                     self.db.query(Vault).filter(Vault.id == source_file.vault_id).first(), dest)
            if why:
                raise PermissionDeniedError(why)
        # Quota: the destination gains a full copy of the bytes, so enforce the SAME two limits every
        # upload path does — the per-vault size_limit AND the deployment-wide stored-bytes cap. Doing
        # it here covers every re-encrypt caller (file copy, cross-vault move, recursive folder copy),
        # so none can bypass a limit the normal upload honours. This is the early answer, before the
        # whole file is re-encrypted; finalize checks both again under lock as the row is written, which
        # is what holds when several copies finish at once.
        # A move between two vaults of one owner leaves their stored bytes as they were: the moved file's bytes are
        # credited to the owner's storage limit, here and at the finish (_claim_room), never counted twice.
        credit = int(source_file.size_bytes or 0) if moving_within_owner else 0
        self._refuse_a_copy_without_room(dest_vault_id, source_file.size_bytes or 0, user=user, stored_credit=credit)
        name = source_file.original_name or source_file.name
        mime = source_file.mime_type
        # Open the decrypting reader first: this authorizes READ on the source vault and enforces any
        # per-file password, so a copier who cannot read the source never reaches the write.
        source_id = source_file.id
        reader = self.open_download_stream(source_id, user,
                                           file_password=source_file_password, allow_share=False)
        try:
            file_info, ctx = self.upload_file_streaming(
                dest_vault_id, name, user, folder_id=dest_folder_id, mime_type=mime,
            )
            hasher = hashlib.sha256()
            with ctx:
                try:
                    for chunk in reader.chunks():
                        hasher.update(chunk)
                        ctx.write_chunk(chunk)
                except ObjectChangedDuringRead:
                    # Deleted while it was read: said as that, not as an internal error.
                    if self.db.query(File.id).filter(File.id == source_id).first() is None:
                        raise FileNotFoundError("File not found") from None
                    raise
            total = ctx.total_bytes
        finally:
            reader.close()
        file_info['stored_credit'] = min(credit, total)
        with self.gone_unless_recorded(file_info):
            # A file-level password goes with the copy (same hash → same protection), in the row it is stored with.
            # The reader above already proved the caller can read the source, so this grants no new access. Asked as it
            # stands now; a source deleted while it was read is not copied.
            source = self.db.query(File.password_hash).filter(File.id == source_id).first()
            if source is None:
                self._give_up(file_info, FileNotFoundError("File not found"))
            file_info['password_hash'] = source.password_hash
            try:
                # The right to replace a file as it is now: it was asked before the whole file was written.
                new_file = self.finalize_streaming_upload(
                    file_info, total, hasher.hexdigest(), may_replace=may_replace,
                    replace_same_name=replace_same_name and self.permission_service.can_access_vault(
                        user, dest_vault_id, VaultPermissionEnum.DELETE),
                )
            except StorageLimitExceeded as refused:
                # Another file took the room since the check above; the copy is removed already. Over the
                # destination owner's limits, the sentence finalize gave already says which.
                if refused.kind not in _COPY_REFUSALS:
                    raise
                raise StorageLimitExceeded(_COPY_REFUSALS[refused.kind], kind=refused.kind,
                                           used=refused.used, cap=refused.cap) from None
        try:
            new_file.id                                    # read here: the callers name the copy by it
        except ObjectDeletedError:
            raise self._the_copy_went(dest_vault_id) from None
        return new_file

    def copy_file(self, file_id, user, dest_vault_id, dest_folder_id=None, *,
                  source_file_password=None, replace_same_name=False, may_replace=None):
        """Copy a file into dest_vault_id/dest_folder_id, leaving the original in place. Standard
        vaults only (server cannot re-encrypt a ZK blob). Returns the new File."""
        src_file = self.db.query(File).filter(File.id == file_id).first()
        if not src_file or file_expiry.is_expired(src_file):
            raise FileNotFoundError("File not found")
        src_vault = self.db.query(Vault).filter(Vault.id == src_file.vault_id).first()
        dest_vault = self.db.query(Vault).filter(Vault.id == dest_vault_id).first()
        if not dest_vault:
            raise VaultNotFoundError("Destination vault not found")
        self._require_standard(src_vault, "source")
        self._require_standard(dest_vault, "destination")
        self._dest_folder_or_raise(dest_vault_id, dest_folder_id)
        # Quota (per-vault size_limit + deployment cap) is enforced in _stream_copy_file_record so
        # every re-encrypt path shares one check.
        return self._stream_copy_file_record(
            src_file, user, dest_vault_id, dest_folder_id,
            source_file_password=source_file_password, replace_same_name=replace_same_name, may_replace=may_replace,
        )

    def move_file(self, file_id, user, dest_vault_id, dest_folder_id=None, *,
                  source_file_password=None, replace_same_name=False, may_replace=None, still_to_remove=None):
        """Move a file. Within the same vault this is a reparent (no re-encryption). Across vaults it
        re-encrypts into the destination (Standard↔Standard) and then deletes the source: that is not for the event
        loop. ``still_to_remove``: for a move within the vault, as rename_file's."""
        src_file = self.db.query(File).filter(File.id == file_id).first()
        # An expired file is gone: moving it -- even a reparent, which reads no bytes -- is refused.
        if not src_file or file_expiry.is_expired(src_file):
            raise FileNotFoundError("File not found")
        dest_vault = self.db.query(Vault).filter(Vault.id == dest_vault_id).first()
        if not dest_vault:
            raise VaultNotFoundError("Destination vault not found")
        self._dest_folder_or_raise(dest_vault_id, dest_folder_id)

        if str(dest_vault_id) == str(src_file.vault_id):
            # Within-vault reparent — AAD-safe, allowed by _guard_no_cross_vault_move. Needs WRITE.
            self.permission_service.require_vault_permission(
                user, src_file.vault_id, VaultPermissionEnum.WRITE)
            if str(src_file.folder_id or '') == str(dest_folder_id or ''):
                return src_file  # already there
            expired_blobs = (self._free_an_expired_name(dest_vault_id, dest_folder_id,
                                                        File.name_bi == src_file.name_bi) if src_file.name_bi else [])
            name_bi = src_file.name_bi
            src_file.folder_id = dest_folder_id
            src_file.updated_at = datetime.now(timezone.utc)
            try:
                self._commit_a_move("file", src_file)
            except DuplicateNameError:
                if may_replace is None:
                    raise
                # A move within a vault replaces nothing: whoever asked is told what stands there.
                raise NameTakenError(self.files_in_the_way(
                    dest_vault, dest_vault_id, dest_folder_id, frozenset(), name_bi=name_bi)) from None
            self._remove_now_or_later(expired_blobs, still_to_remove)
            return src_file

        # Cross-vault move = re-encrypt into the destination, then delete the source. Standard only.
        src_vault = self.db.query(Vault).filter(Vault.id == src_file.vault_id).first()
        self._require_standard(src_vault, "source")
        self._require_standard(dest_vault, "destination")
        # Removing the source is a DELETE; the destination write authorizes WRITE inside the copy.
        self.permission_service.require_vault_permission(
            user, src_file.vault_id, VaultPermissionEnum.DELETE)
        # Quota is enforced in _stream_copy_file_record (per-vault size_limit + deployment cap). Between two vaults
        # of one owner, or of one secure room, the file's bytes leave one as they reach the other: credited to the
        # owner's storage limit, or the room's.
        try:
            new_file = self._stream_copy_file_record(
                src_file, user, dest_vault_id, dest_folder_id,
                source_file_password=source_file_password, replace_same_name=replace_same_name,
                may_replace=may_replace,
                moving_within_owner=((getattr(src_vault, 'owner_id', None) is not None
                                      and src_vault.owner_id == getattr(dest_vault, 'owner_id', None))
                                     or (getattr(src_vault, 'room_id', None) is not None
                                         and src_vault.room_id == getattr(dest_vault, 'room_id', None))),
            )
            # Copy is durable before the source is removed: a failure here leaves a copy (safe), never a
            # hole. delete_file re-checks DELETE, and that the copy still stands, and securely destroys the
            # source blob. The copy is read out first: once the source is gone it may be deleted at any
            # moment, and the answer still names it.
            self.db.expunge(new_file)
            try:
                self.delete_file(file_id, user, reason="moved", while_stands=(dest_vault_id, new_file.id))
            except FileNotFoundError:
                # Somebody deleted or replaced the source as it was copied: it is there and no longer here, which is
                # all a move does. Answered "not found", nobody was told of the copy, or of a file it replaced.
                self.db.rollback()
                if self.db.query(File.id).filter(File.id == file_id).first() is not None:
                    raise                             # it stands, moved out of what a limited credential reaches
                new_file.original_went = True         # for a caller that says so (app/core/upload_link_move.py)
        except DestinationGoneError as gone:
            raise DestinationGoneError(gone.gone, f"{gone} {_NOT_MOVED}") from None
        return new_file

    def _commit_a_move(self, kind, moved):
        """Commit a move within a vault (``kind``: a file or a folder). What was deleted while it waited is said as
        that: a folder that went is not a name that is taken. ``moved``, its row, is read out before the commit and
        leaves the session: whoever waited for the move may delete it at once, and the answer still names it."""
        try:
            self.db.flush()
            self.db.refresh(moved)
            self.db.expunge(moved)
            self.db.commit()
        except StaleDataError:
            self.db.rollback()
            raise {"file": FileNotFoundError, "folder": FolderNotFoundError}[kind](
                f"{kind.capitalize()} not found") from None
        except IntegrityError as e:
            self.db.rollback()
            if _names_a_row_that_went(e):
                raise DestinationGoneError('folder', _FOLDER_GONE) from None
            raise DuplicateNameError(f"A {kind} with that name already exists in the destination.") from None

    def move_folder(self, folder_id, user, dest_vault_id, dest_parent_folder_id=None):
        """Move a folder within its vault (a reparent). Cross-vault folder moves are not supported."""
        folder = self.db.query(Folder).filter(Folder.id == folder_id).first()
        if not folder:
            raise FolderNotFoundError("Folder not found")
        if str(dest_vault_id) != str(folder.vault_id):
            raise FileServiceError(
                "Moving a folder to a different vault is not supported yet; move its files instead.")
        self.permission_service.require_vault_permission(
            user, folder.vault_id, VaultPermissionEnum.WRITE)
        self._refuse_a_fixed_folder(folder.id)
        # Moves within one vault take turns at the vault's row, and each looks at where the folders lie then: two moved
        # into each other at once would each find the other still outside, and both would lie where nobody finds them.
        self.db.query(Vault.id).filter(Vault.id == folder.vault_id).with_for_update(key_share=True).first()
        folder = self.db.query(Folder).filter(Folder.id == folder_id).populate_existing().first()
        if not folder:
            raise FolderNotFoundError(f"Folder not found: {folder_id}")
        self._dest_folder_or_raise(dest_vault_id, dest_parent_folder_id)
        self._assert_not_into_self_or_descendant(folder_id, dest_parent_folder_id)
        if str(folder.parent_folder_id or '') == str(dest_parent_folder_id or ''):
            return folder  # already there
        folder.parent_folder_id = dest_parent_folder_id
        folder.updated_at = datetime.now(timezone.utc)
        self._commit_a_move("folder", folder)
        return folder

    def copy_folder(self, folder_id, user, dest_vault_id, dest_parent_folder_id=None):
        """Recursively copy a folder (and its files + subfolders) within one vault. Standard vaults
        only; cross-vault folder copies are not supported (copy the files instead)."""
        folder = self.db.query(Folder).filter(Folder.id == folder_id).first()
        if not folder:
            raise FolderNotFoundError("Folder not found")
        if str(dest_vault_id) != str(folder.vault_id):
            raise FileServiceError(
                "Copying a folder to a different vault is not supported yet; copy its files instead.")
        vault = self.db.query(Vault).filter(Vault.id == folder.vault_id).first()
        self._require_standard(vault, "source")
        self._dest_folder_or_raise(dest_vault_id, dest_parent_folder_id)
        self._assert_not_into_self_or_descendant(folder_id, dest_parent_folder_id)
        # The whole tree is measured before its first folder is made: each file is checked again as it is copied,
        # but a copy refused there (the item limit, the vault's or the deployment's storage limit, the free space
        # the volume keeps) kept the folders and files it had made, and the refusal said nothing of them.
        folders, files, size, largest = self._folder_tree_size(folder)
        if folders + files > self._COPY_MAX_ITEMS:
            raise FileServiceError("Folder is too large to copy (item limit reached).")
        if files:
            # As the first file's own check would ask, with the bytes of them all, and the largest of them against
            # the vault owner's file size. A tree of folders alone copies no bytes, and is not asked, as before.
            self._refuse_a_copy_without_room(dest_vault_id, size, largest=largest, user=user)
        counter = [0, 0]                            # copied; gone before their turn came
        copy_id = said_when_its_vault_went(self.db, dest_vault_id)(self._copy_folder_recursive)(
            folder, user, dest_vault_id, dest_parent_folder_id, counter)
        copy = self.db.query(Folder).filter(Folder.id == copy_id).first()
        if copy is None:
            raise self._the_copy_went(dest_vault_id)
        # Never answered as a whole copy: the original may be gone. Something new further down makes up for nothing.
        if counter[1] or counter[0] < folders + files:
            raise SourceChangedError(copy_id, counter[0], max(folders + files, sum(counter)))
        return copy

    def _folder_tree_size(self, folder):
        """(folders, files, bytes, the largest file's bytes) of the copy of ``folder`` that _copy_folder_recursive
        makes: the folder and every folder under it, and the files in them that have not expired, with their bytes.
        Stops counting once past _COPY_MAX_ITEMS: no level reads more rows than that."""
        past = self._COPY_MAX_ITEMS + 1
        folders, files, size, largest, level = 0, 0, 0, 0, [folder.id]
        while level and folders + files <= self._COPY_MAX_ITEMS:
            folders += len(level)
            sizes = self.db.query(File.size_bytes).filter(
                File.vault_id == folder.vault_id, File.folder_id.in_(level), file_expiry.live_clause()).limit(past).all()
            files += len(sizes)
            size += sum(int(row[0] or 0) for row in sizes)
            largest = max([largest, *(int(row[0] or 0) for row in sizes)])
            level = [row[0] for row in self.db.query(Folder.id).filter(
                Folder.vault_id == folder.vault_id, Folder.parent_folder_id.in_(level)).limit(past).all()]
        return folders, files, size, largest

    def _copy_folder_recursive(self, folder, user, dest_vault_id, dest_parent_folder_id, counter):
        """The id of the copy of ``folder``. ``counter``: how many folders and files were copied, and how many left out.
        Each is read again as its turn comes, and one may have gone while those before it were copied (copy_folder)."""
        counter[0] += 1
        if counter[0] > self._COPY_MAX_ITEMS:
            raise FileServiceError("Folder is too large to copy (item limit reached).")
        source_vault, source_id = folder.vault_id, folder.id
        new_id = self.create_folder(
            dest_vault_id, folder.name, user, parent_folder_id=dest_parent_folder_id).id
        # Copy the files directly under this folder. An expired file is gone, so it is not copied.
        for (file_id,) in self.db.query(File.id).filter(
                File.vault_id == source_vault, File.folder_id == source_id, file_expiry.live_clause()).all():
            standing = self.db.query(File).filter(File.id == file_id, file_expiry.live_clause())
            f = standing.first()
            if f is None:
                counter[1] += 1
                continue
            if counter[0] >= self._COPY_MAX_ITEMS:
                raise FileServiceError("Folder is too large to copy (item limit reached).")
            try:
                self._stream_copy_file_record(f, user, dest_vault_id, new_id)
            except FileNotFoundError:
                self.db.rollback()
                if standing.first() is not None:    # not that it went: its bytes are missing, for one
                    raise
                counter[1] += 1
                continue
            counter[0] += 1
        # Recurse into subfolders.
        for (sub_id,) in self.db.query(Folder.id).filter(
                Folder.vault_id == source_vault, Folder.parent_folder_id == source_id).all():
            sub = self.db.query(Folder).filter(Folder.id == sub_id).first()
            if sub is None:
                counter[1] += 1
                continue
            self._copy_folder_recursive(sub, user, dest_vault_id, new_id, counter)
        return new_id

    def short_of_room(self, vault_id: uuid.UUID, size: int):
        """The room of the volume a vault's files are on, when one of ``size`` bytes would leave it less than the free
        space it keeps (app/core/free_space.py, short_of); None when there is room."""
        from app.core import free_space
        vault = self._get_vault_path(vault_id)
        return free_space.short_of(size, next((path for path in (vault / "files", vault) if path.exists()),
                                              self.storage_path))

    def refuse_without_room(self, vault_id: uuid.UUID, size: int) -> None:
        """Refuse a file of ``size`` bytes before the first of them is written (StorageLimitExceeded, 'disk')."""
        short = self.short_of_room(vault_id, size)
        if short is not None:
            raise _disk_refusal(short)

    def _get_vault_path(self, vault_id: uuid.UUID) -> Path:
        """Get physical path for vault directory."""
        return self.storage_path / str(vault_id)
    
    def _get_folder_path(self, vault_id: uuid.UUID, folder_id: uuid.UUID) -> Path:
        """Get physical path for folder directory."""
        return self._get_vault_path(vault_id) / "folders" / str(folder_id)
    
    def _id_is_spent(self, object_id) -> bool:
        """Has this id ever been taken out of circulation?

        The check every client-choosable id needs, and the one thing all three of them used to
        get wrong in the same way: they asked whether a row holds the id NOW. A deleted row holds
        nothing, so every id a deleted object used to own was free again -- and deleting an object
        does not reliably erase its bytes, so re-claiming one can put an old version back where a
        reader will find it and authenticate it.
        """
        from app.core.models import RetiredObjectId
        return self.db.query(RetiredObjectId.id).filter(
            RetiredObjectId.id == object_id).first() is not None

    def _get_file_storage_path(
        self,
        vault_id: uuid.UUID,
        file_id: uuid.UUID,
        folder_id: Optional[uuid.UUID] = None
    ) -> Path:
        """Get physical storage path for file."""
        if folder_id:
            return self._get_folder_path(vault_id, folder_id) / str(file_id)
        else:
            return self._get_vault_path(vault_id) / "files" / str(file_id)


def _fixed_windows(handle, window: int = 1024 * 1024):
    """Yield a file in fixed-size pieces.

    For the zero-knowledge path, where the blob is one opaque object with no record structure to
    follow. The window doubles as the hold-back size, so it bounds what a failing checksum costs.
    """
    while True:
        piece = handle.read(window)
        if not piece:
            return
        yield piece
        del piece       # not held on to while the next one is read


def _fernet_pieces(handle, decrypt_chunk_stream):
    """Yield the legacy Fernet stream's plaintext one token at a time.

    A thin wrapper so the caller receives pieces rather than a joined result; the generator it
    wraps already produced them one at a time.
    """
    for piece in decrypt_chunk_stream(handle):
        yield piece
