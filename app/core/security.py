"""
Security utilities for password hashing, encryption, and credential generation.
Implements industry-standard security practices.
"""
import bisect
import enum
import os
import re
import secrets
import hashlib
import hmac
import base64
import struct
from array import array
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple
import uuid

from argon2 import PasswordHasher, extract_parameters
from argon2.exceptions import VerifyMismatchError, InvalidHash
from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import jwt  # PyJWT (maintained); HS256-only. jwt.encode/decode signatures match the prior jose usage.

from app.core.config import initialize_runtime, runtime_is_initialized, settings
from app.core import hash_slots


# Argon2 password hasher (winner of Password Hashing Competition)
password_hasher = PasswordHasher(
    time_cost=3,  # Number of iterations
    memory_cost=65536,  # Memory usage in KiB (64 MB)
    parallelism=4,  # Number of parallel threads
    hash_len=32,  # Length of hash in bytes
    salt_len=16  # Length of salt in bytes
)

def _runtime_settings():
    """Resolve validated settings when a helper operation is first requested."""
    if not runtime_is_initialized():
        initialize_runtime(interactive=False)
    return settings


def _fernet():
    """Resolve file encryption only when a cryptographic operation is requested."""
    return Fernet(_runtime_settings().encryption_key.encode())


def encrypt_secret(plaintext: str) -> str:
    """Encrypt a short reversible secret (e.g. a stored SMTP password) at rest with the deployment
    Fernet key. Returns a Fernet token string. Empty/None -> "" (nothing to encrypt)."""
    if not plaintext:
        return ""
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


# --- Sealed secrets under AES-256-GCM (docs/design/vault-sealed-secret-v1.md) ---------------------------------
# A second format for what encrypt_secret seals: "dvss1:k<key version>:" then base64url (no padding) of
# nonce || ciphertext || tag, under a key derived for each key version from the deployment key, with the header
# and the purpose of the place it is stored as associated data. This build reads it beside Fernet and never
# writes it: encrypt_secret keeps writing Fernet until every release a deployment may roll back to reads it.


class SecretPurpose(str, enum.Enum):
    """The one table of the places that keep a sealed secret (section 2 of the format). Each reader names the
    purpose of the place it reads; a value sealed for another purpose does not open there."""

    MAIL_RELAY_PASSWORD = "mail-relay-password"
    SECOND_FACTOR_SEED = "second-factor-seed"
    KEY_CANARY = "key-canary"
    SSO_CLIENT_SECRET = "sso-client-secret"
    SSO_ID_TOKEN = "sso-id-token"
    REGISTRATION_CHALLENGE_KEY = "registration-challenge-key"
    KEY_UPDATE_CHALLENGE_KEY = "key-update-challenge-key"
    KEY_PROOF_CHALLENGE_KEY = "key-proof-challenge-key"
    ACCOUNT_CHALLENGE_KEY = "account-challenge-key"
    ACCOUNT_CHALLENGE = "account-challenge"
    CALL_MEDIA_SECRET = "call-media-secret"


class SealedSecretRefused(ValueError):
    """A value of the AES-256-GCM sealed-secret format that this build does not open. ``step`` names the step of
    the format's reading order that refused it. A refusal is never answered with the stored text."""

    def __init__(self, step: str, message: str):
        super().__init__(message)
        self.step = step


class SealedSecretUnsupported(SealedSecretRefused):
    """Sealed in a format version this build does not know, or under a key version it does not hold: written by a
    newer release, or the key it names is missing. Update DockVault, or restore that key."""


class SealedSecretInvalid(SealedSecretRefused):
    """Of format version 1, under a key version this build holds, and it does not open: malformed, longer than the
    format allows, changed, sealed for another purpose, or sealed under another key with the same version."""


_SEALED_SECRET_LABEL = "dvss1:"
_SEALED_SECRET_FAMILY = re.compile(r"dvss[0-9]+:")         # ASCII digits only: \d would take other scripts' digits
_SEALED_SECRET_KEY_VERSION = re.compile(r"k([1-9][0-9]{0,4}):")
_SEALED_SECRET_BODY = re.compile(r"[A-Za-z0-9_-]+")
# The row identifier of a place, bound into the associated data of every purpose but the ID token's.
_SEALED_SECRET_ROW = re.compile(r"[a-z0-9_-]{1,64}")
_SEALED_SECRET_MAX_KEY_VERSION = 65535
# The key of each key version: HKDF-SHA256 over the deployment key's text, with a salt and an info no other key
# uses. The registry records this derivation in the suite's params.
_SEALED_SECRET_KDF = "HKDF-SHA256"
_SEALED_SECRET_HKDF_SALT = b"dockvault-sealed-secret-v1"
_SEALED_SECRET_HKDF_INFO_PREFIX = b"dockvault-sealed-secret-key:"
_SEALED_SECRET_NONCE = 12
_SEALED_SECRET_TAG = 16
_SEALED_SECRET_MAX_PLAINTEXT = 65536
_SEALED_SECRET_MIN_BODY = _SEALED_SECRET_NONCE + 1 + _SEALED_SECRET_TAG
_SEALED_SECRET_MAX_BODY = _SEALED_SECRET_NONCE + _SEALED_SECRET_MAX_PLAINTEXT + _SEALED_SECRET_TAG
# The longest header and the body of the largest plaintext, as base64url without padding.
_SEALED_SECRET_MAX_CHARS = (len(f"{_SEALED_SECRET_LABEL}k{_SEALED_SECRET_MAX_KEY_VERSION}:")
                            + -(-4 * _SEALED_SECRET_MAX_BODY // 3))


def is_fernet_token(value) -> bool:
    """Whether ``value`` has the shape of what encrypt_secret writes, under whichever key: base64url of the version
    byte 0x80, a time, an IV, whole AES blocks and a tag. It says nothing of whether this server can open it."""
    if not isinstance(value, str) or not value.startswith("gA") or not value.isascii():
        return False
    try:
        raw = base64.b64decode(value, altchars=b"-_", validate=True)
    except ValueError:
        return False
    # 1 version + 8 time + 16 IV + at least one block of 16 + 32 tag
    return raw[0] == 0x80 and len(raw) >= 73 and (len(raw) - 57) % 16 == 0


def is_sealed_secret(value) -> bool:
    """Whether ``value`` is of the AES-256-GCM sealed-secret family: it begins with "dvss", ASCII digits and a
    colon. Such a value is read as that format to the end, and never as a Fernet token or as plaintext."""
    return isinstance(value, str) and _SEALED_SECRET_FAMILY.match(value) is not None


def _secret_purpose(purpose) -> "SecretPurpose":
    if not isinstance(purpose, SecretPurpose):
        raise TypeError("a sealed secret is read for one of the purposes of SecretPurpose")
    return purpose


def purpose_binds_row(purpose) -> bool:
    """Whether a value of ``purpose`` is bound to the row of its place as well as to the purpose. Every purpose
    is, but the ID token's, which moves verbatim between rows and stores."""
    return _secret_purpose(purpose) is not SecretPurpose.SSO_ID_TOKEN


def _secret_row(purpose: "SecretPurpose", row) -> Optional[str]:
    """The row identifier a reader of ``purpose`` was given: required, as 1 to 64 lowercase letters, digits,
    hyphens or underscores (a UUID in its canonical text), for a purpose that binds one, and refused for the ID
    token. A mistake here is the caller's, so it is a TypeError, never a refusal of the stored value."""
    if not purpose_binds_row(purpose):
        if row is not None:
            raise TypeError("the ID token is bound to no row")
        return None
    if not isinstance(row, str) or not _SEALED_SECRET_ROW.fullmatch(row):
        raise TypeError("a sealed secret of this purpose is read with the identifier of its row")
    return row


def _sealed_secret_keys() -> dict:
    """The deployment key of each key version this build holds: version 1 is ENCRYPTION_KEY, as configured."""
    return {1: _runtime_settings().encryption_key}


def _sealed_secret_key(key_text: str, key_version: int) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=_SEALED_SECRET_HKDF_SALT,
        info=_SEALED_SECRET_HKDF_INFO_PREFIX + str(key_version).encode("ascii"),
    ).derive(key_text.encode("utf-8"))


def _open_sealed_secret(value: str, purpose: "SecretPurpose", row: Optional[str]) -> str:
    """Open a value of the sealed-secret family for ``purpose`` and the ``row`` of its place (None for the ID
    token), in the format's reading order. Raises SealedSecretUnsupported or SealedSecretInvalid; never answers
    with the stored text."""
    family = _SEALED_SECRET_FAMILY.match(value)
    if family.group(0) != _SEALED_SECRET_LABEL:
        raise SealedSecretUnsupported("format-version", "sealed in a format version this build does not read")
    if len(value) > _SEALED_SECRET_MAX_CHARS:
        raise SealedSecretInvalid("too-long", "longer than a sealed secret can be")
    rest = value[family.end():]
    field = _SEALED_SECRET_KEY_VERSION.match(rest)
    if field is None or int(field.group(1)) > _SEALED_SECRET_MAX_KEY_VERSION:
        raise SealedSecretInvalid("key-version-field", "the key-version field is not written as the format writes it")
    key_version = int(field.group(1))
    keys = _sealed_secret_keys()
    if key_version not in keys:
        raise SealedSecretUnsupported("key-version", "sealed under a key version this build does not hold")
    body = rest[field.end():]
    if not _SEALED_SECRET_BODY.fullmatch(body) or len(body) % 4 == 1:
        raise SealedSecretInvalid("body-encoding", "the body is not base64url without padding")
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != body:
        raise SealedSecretInvalid("body-encoding", "the body is not written in its one canonical form")
    if not _SEALED_SECRET_MIN_BODY <= len(raw) <= _SEALED_SECRET_MAX_BODY:
        raise SealedSecretInvalid("body-length", "the body is shorter or longer than the format allows")
    from app.core import crypto_providers
    from app.core.crypto_providers import OpenFailed, uses
    header = value[:family.end() + field.end()]
    aad = header + purpose.value + ("" if row is None else ":" + row)
    try:
        data = crypto_providers.PROVIDERS.aead_for(uses.SEALED_SECRET).open(
            _sealed_secret_key(keys[key_version], key_version), raw[:_SEALED_SECRET_NONCE],
            raw[_SEALED_SECRET_NONCE:], aad.encode("ascii"))
    except OpenFailed:
        raise SealedSecretInvalid("authentication", "does not open under its key version for this purpose") from None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise SealedSecretInvalid("text", "opens to bytes that are not UTF-8 text") from None


def decrypt_secret(stored: str, purpose: SecretPurpose, row: Optional[str] = None) -> str:
    """Decrypt a value written by encrypt_secret, for the ``purpose`` of the place it was read from and, for
    every purpose but the ID token, the identifier of that place's ``row``.

    A value of the AES-256-GCM sealed-secret format opens as that format says, or raises SealedSecretUnsupported
    or SealedSecretInvalid: it is never used as the secret itself. Back-compat: a value that is neither that nor a
    valid Fernet token (a LEGACY plaintext credential written before at-rest encryption) is returned unchanged, so
    existing profiles keep working and are transparently re-encrypted the next time they are saved."""
    purpose = _secret_purpose(purpose)
    row = _secret_row(purpose, row)
    if not stored:
        return ""
    if is_sealed_secret(stored):
        return _open_sealed_secret(stored, purpose, row)
    try:
        return _fernet().decrypt(stored.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeDecodeError):
        return stored  # legacy plaintext (pre-encryption) — used as-is until re-saved


def decrypt_secret_strict(stored: str, purpose: SecretPurpose, row: Optional[str] = None) -> str:
    """Decrypt a value written by encrypt_secret, and ONLY such a value, for the ``purpose`` of the place it was
    read from and, for every purpose but the ID token, the identifier of that place's ``row``.

    decrypt_secret hands a value that is not a Fernet token back unchanged, which is right for a stored
    credential written before at-rest encryption and wrong for anything a verifier then relies on: there
    a planted plaintext value would be used as if this server had sealed it. This variant raises
    ValueError for an empty value, a value that is not a Fernet token, and one sealed under another key. A value
    of the AES-256-GCM sealed-secret format opens as that format says, or raises SealedSecretUnsupported or
    SealedSecretInvalid, both ValueError."""
    purpose = _secret_purpose(purpose)
    row = _secret_row(purpose, row)
    if not stored or not isinstance(stored, str):
        raise ValueError("no sealed value")
    if is_sealed_secret(stored):
        return _open_sealed_secret(stored, purpose, row)
    try:
        return _fernet().decrypt(stored.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("not a value sealed by this deployment") from exc

# --- AES-256-GCM chunked at-rest stream (format version 0x10) ---------------
# The legacy at-rest format is a global-key Fernet chunk stream (encrypt_chunk /
# decrypt_chunk_stream). Fernet has no AAD, so a stored blob is not bound to the
# vault/file it belongs to — an operator with disk access could swap one file's blob
# for another's. This new format uses AES-256-GCM with a per-chunk AAD = domain ||
# vault_id || file_id || chunk_index, binding every chunk to its vault+file (no
# cross-file/vault swap) and its position (no reorder). Whole-file truncation/tamper is
# independently caught by the stored plaintext SHA-256 that download_file verifies, so
# the chunk stream itself does not need a length/EOF marker.
#
# Keying: a deployment ROOT key is derived from settings.encryption_key (same secret
# lifecycle as the Fernet stream), and each FILE gets its own subkey via
# HKDF(root, info=vault_id||file_id). Per-file subkeys keep the AES-GCM random-nonce
# collision budget per-file (~2^32 chunks) instead of deployment-wide, and add a
# key-level vault+file binding on top of the AAD.
#
# Backward compatibility: NEW Standard-vault writes use this format; OLD Fernet-stream
# files keep being read by decrypt_chunk_stream (detected by the absence of the magic
# header). Zero-knowledge vaults are unaffected (their blobs are stored verbatim);
# their swap-resistance is the client's own AEAD + the server-stored checksum, not this
# AAD (the server holds no key for a ZK vault).
def _gcm_stream_root_key():
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b'dockvault-gcm-chunk-stream-key-v1',
        info=b'at-rest-content',
    ).derive(_runtime_settings().encryption_key.encode())

# Detected by comparing the FULL magic (all of GCM_STREAM_MAGIC), not a fixed-length prefix.
GCM_STREAM_MAGIC = b'DockVault'
GCM_STREAM_VERSION = 0x10  # stream-format version byte
_GCM_STREAM_HEADER = GCM_STREAM_MAGIC + bytes([GCM_STREAM_VERSION]) + b'\x00\x00'  # +2 reserved
_GCM_NONCE_SIZE = 12
_CHUNK_AAD_DOMAIN = b'dockvault-chunk-aad-v1'

# --- Format version 0x20: the same records, plus a terminal that makes truncation
# --- detectable ------------------------------------------------------------------
# 0x10 authenticates every record against its vault, file and position, so a record cannot be
# swapped or reordered. What it cannot see is a record that is simply NOT THERE: a file cut short
# decrypts perfectly up to the cut, and the only thing that noticed was the stored plaintext
# checksum -- a bare hash in a column, which is not an integrity mechanism against anyone who can
# write that column.
#
# 0x20 ends the stream with an authenticated terminal record binding the record count and the
# total plaintext length, and requires the file to end there. A truncated file now fails to
# produce a terminal, and a terminal cannot be lifted from a shorter file because it authenticates
# a different count and length.
#
# Version 0x20 rather than 0x11: a test constructs its "unknown version" probe as
# STANDARD_VERSION + 1, and a gap reads as a new generation rather than an increment.
GCM_STREAM_VERSION_V2 = 0x20
_GCM_STREAM_HEADER_V2_PREFIX = GCM_STREAM_MAGIC + bytes([GCM_STREAM_VERSION_V2]) + b'\x00\x00'
# 16 random bytes naming ONE write of an object, stored in the header and bound into every
# record's associated data.
#
# Without it a terminal authenticates only (vault, file, count, length), and any two writes of the
# same object that happen to have the same shape produce interchangeable terminals. An actor with
# disk access who kept an earlier write's terminal could then cut the current object down to a
# matching record count, reattach that terminal, and the result would authenticate as a complete
# file. The object id alone cannot separate the two writes: it is deliberately stable across a
# resumed upload, because the name is sealed against it.
#
# The same reasoning, and the same 16 bytes, already appear in the zero-knowledge content format.
_WRITE_ID_SIZE = 16
_GCM_STREAM_HEADER_V2_SIZE = len(_GCM_STREAM_HEADER_V2_PREFIX) + _WRITE_ID_SIZE
_CHUNK_AAD_DOMAIN_V2 = b'dockvault-chunk-aad-v2'
_TERMINAL_AAD_DOMAIN_V2 = b'dockvault-terminal-aad-v2'
# The marker in a record's length field that says "this is the terminal". The invariant below is
# part of the grammar, not an arithmetic coincidence of today's numbers: if a legal data record
# could ever be this long, a reader could not tell the two apart.
_TERMINAL_MARKER = 0xFFFFFFFF

# Absolute format constants, deliberately NOT configuration. An earlier draft derived the ceiling
# from the deployment's maximum file size; that is a data-loss bug, because the setting is mutable
# downward at runtime and nothing rewrites blobs, so lowering it would make every larger existing
# object permanently unreadable. A reader's willingness to parse must not depend on a value that
# can change under it.
MAX_CHUNK_SIZE = 8 * 1024 * 1024                       # above the largest writer chunk (5 MiB)
MAX_RECORD_BYTES = MAX_CHUNK_SIZE + _GCM_NONCE_SIZE + 16
# 0x20 requires at least one plaintext byte per data record (5.2), so 29. 0x10 does NOT, and this
# is not a theoretical difference: the frozen v0.10.0 release vector for 0x10 contains a
# zero-plaintext record, and the independent cross-implementation decoder pins that floor at 28.
# Applying the stricter number to the retained reader made a released, contract-pinned class of
# object permanently undownloadable: the frozen release fixture for 0x10 contains exactly such a
# record, so this is a rule the repository already pins, not a hypothetical.
MIN_RECORD_BYTES = _GCM_NONCE_SIZE + 16 + 1            # 0x20: nonce + tag + one plaintext byte
MIN_RECORD_BYTES_V1 = _GCM_NONCE_SIZE + 16             # 0x10: a zero-plaintext record is legal
# Not file-ceiling / chunk-size, which gives ~1,024 and looks generous. The resumable path's record
# count is driven by the client-chosen chunk count, capped at 200,000, plus 1 MiB sub-splitting
# inside each staged chunk -- so the largest legitimate count is around 201,024.
MAX_RECORDS = 2 ** 21
# The implied ceiling, recorded rather than enforced: with a cap on records and a cap on each
# record, the total is already bounded and a separate check for it can never fire. An earlier
# version had one, which was dead code that read like a safeguard.
MAX_TOTAL_PLAINTEXT = MAX_RECORDS * MAX_CHUNK_SIZE
# A different overhead model: Fernet's token expands the plaintext by base64 and a 57-byte
# envelope, so its records are legitimately larger than a GCM record of the same chunk.
MAX_FERNET_RECORD_BYTES = 12 * 1024 * 1024

assert MAX_RECORD_BYTES < _TERMINAL_MARKER, (
    "a legal data record must never be able to carry the terminal's length marker")


def _chunk_stream_aad_v2(vault_id, file_id, write_id: bytes, index: int) -> bytes:
    """Per-record associated data for 0x20.

    Three separations from v1, each load-bearing. The domain advances to v2, so a record lifted
    out of a 0x10 file cannot authenticate inside a 0x20 one. The terminal has a domain of its own,
    so neither can be accepted as the other. And the VERSION BYTE is bound -- not obvious, because
    the relabel-0x20-as-0x10 downgrade already fails on the domain alone; it matters for the next
    version, which might change reserved-byte semantics while keeping these domains and would
    otherwise be freely downgradeable to 0x20.

    The encoding is injective: every field after the domain is fixed-width, so the total length
    determines the domain length and therefore the field split. A future domain MUST keep that
    property -- no variable-width field without a length prefix.
    """
    if len(write_id) != _WRITE_ID_SIZE:
        raise EncryptionError("Malformed write id")
    return (_CHUNK_AAD_DOMAIN_V2 + bytes([GCM_STREAM_VERSION_V2]) + write_id
            + _uuid_bytes(vault_id) + _uuid_bytes(file_id) + struct.pack('>Q', index))


def _terminal_aad_v2(vault_id, file_id, write_id: bytes, chunk_count: int,
                     plaintext_length: int) -> bytes:
    """Associated data for the terminal record. `chunk_count` excludes the terminal itself.

    Both values are known to the writer when it writes this, and recoverable by the reader from
    its own running count and sum as it goes -- so neither has the availability problem that killed
    a related design in this project.

    Note what this does NOT do: the reader never learns these numbers from the terminal. AAD is an
    input to decryption, not an output. The terminal decrypting successfully IS the verification,
    and there is no comparison step afterwards -- any description of one is describing a value
    compared with itself.
    """
    if len(write_id) != _WRITE_ID_SIZE:
        raise EncryptionError("Malformed write id")
    return (_TERMINAL_AAD_DOMAIN_V2 + bytes([GCM_STREAM_VERSION_V2]) + write_id
            + _uuid_bytes(vault_id) + _uuid_bytes(file_id)
            + struct.pack('>Q', chunk_count) + struct.pack('>Q', plaintext_length))


def _uuid_bytes(value) -> bytes:
    """16 raw bytes of a UUID, accepting a uuid.UUID or its string form."""
    return value.bytes if isinstance(value, uuid.UUID) else uuid.UUID(str(value)).bytes


def _chunk_stream_aad(vault_id, file_id, index: int) -> bytes:
    """Per-chunk associated data binding a chunk to its vault, file, and position."""
    return _CHUNK_AAD_DOMAIN + _uuid_bytes(vault_id) + _uuid_bytes(file_id) + struct.pack('>Q', index)


def _gcm_stream_subkey(vault_id, file_id) -> bytes:
    """Per-file 32-byte AES key derived from the deployment root key. Each file having
    its own key makes the AES-GCM random-nonce collision budget per-file (~2^32 chunks)
    rather than deployment-wide, and binds the blob to its vault+file at the KEY level
    (defense in depth on top of the per-chunk AAD). Same encryption_key lifecycle."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b'dockvault-gcm-chunk-subkey-v1',
        info=_uuid_bytes(vault_id) + _uuid_bytes(file_id),
    ).derive(_gcm_stream_root_key())


class GcmChunkStreamCodec:
    """Stateless-per-chunk writer codec for the AES-256-GCM chunked at-rest stream.

    On-disk: [header][record]* where header = MAGIC + 0x10 + 2 reserved and each
    record = [4-byte BE len of (nonce+ct)][12-byte nonce][ciphertext+16-byte tag].
    Each record is encrypted under this file's subkey with AAD =
    _chunk_stream_aad(vault_id, file_id, index).
    """

    def __init__(self, vault_id, file_id):
        self._aesgcm = AESGCM(_gcm_stream_subkey(vault_id, file_id))
        self._vault_id = vault_id
        self._file_id = file_id

    def header(self) -> bytes:
        return _GCM_STREAM_HEADER

    def encrypt(self, chunk: bytes, index: int) -> bytes:
        nonce = secrets.token_bytes(_GCM_NONCE_SIZE)
        aad = _chunk_stream_aad(self._vault_id, self._file_id, index)
        ct = self._aesgcm.encrypt(nonce, chunk, aad)
        return struct.pack('>I', _GCM_NONCE_SIZE + len(ct)) + nonce + ct


class GcmChunkStreamCodecV2(GcmChunkStreamCodec):
    """Writer for format 0x20: the 0x10 records, a v2 AAD, and a terminal.

    Records are NOT required to be uniformly sized, and any rule demanding that would reject
    legitimate uploads: the resumable path re-chunks each staged chunk file at 1 MiB, so a staged
    chunk that is not a multiple of 1 MiB legally emits a short interior record. That is also why
    the header carries no chunk-size field -- there is no single size "fixed at open" for a writer
    to declare.
    """

    def __init__(self, vault_id, file_id):
        super().__init__(vault_id, file_id)
        self._records = 0
        self._plaintext = 0
        # Minted here, once per writer, and never accepted from a caller: a caller able to supply
        # it could reproduce a previous write's value and reopen the replay this closes.
        self._write_id = secrets.token_bytes(_WRITE_ID_SIZE)

    def header(self) -> bytes:
        return _GCM_STREAM_HEADER_V2_PREFIX + self._write_id

    def encrypt(self, chunk: bytes, index: int) -> bytes:
        # The writer is bounded as well as the reader. Without this a writer could emit more
        # records than its own reader accepts, producing an object that uploads successfully and
        # can never be downloaded.
        if self._records >= MAX_RECORDS:
            raise EncryptionError("Too many records for the at-rest format")
        if len(chunk) > MAX_CHUNK_SIZE:
            raise EncryptionError("Chunk exceeds the at-rest format maximum")
        # The minimum is a writer bound too. A zero-length chunk produces a 28-byte record that
        # this format's own reader refuses, so the file would upload and never download. Today the
        # streaming writer returns early on an empty chunk, which makes this unreachable rather
        # than unnecessary.
        if not chunk:
            raise EncryptionError("An empty record is not valid in this format")
        nonce = secrets.token_bytes(_GCM_NONCE_SIZE)
        aad = _chunk_stream_aad_v2(self._vault_id, self._file_id, self._write_id, index)
        ct = self._aesgcm.encrypt(nonce, chunk, aad)
        self._records += 1
        self._plaintext += len(chunk)
        return struct.pack('>I', _GCM_NONCE_SIZE + len(ct)) + nonce + ct

    def terminal(self) -> bytes:
        """The closing record: a length marker, a nonce, and a tag over empty plaintext.

        Exactly 28 bytes after the length field, and a reader must read exactly that rather than
        reading to end-of-file -- otherwise strict EOF is unreachable and trailing bytes get
        misreported as a corrupt tag.
        """
        nonce = secrets.token_bytes(_GCM_NONCE_SIZE)
        aad = _terminal_aad_v2(self._vault_id, self._file_id, self._write_id,
                               self._records, self._plaintext)
        tag = self._aesgcm.encrypt(nonce, b'', aad)
        return struct.pack('>I', _TERMINAL_MARKER) + nonce + tag


class IdentityChunkCodec:
    """Passthrough codec for zero-knowledge vaults: store the client's ciphertext
    verbatim with no header (parity with the previous identity-lambda behaviour)."""

    def header(self) -> bytes:
        return b''

    def encrypt(self, chunk: bytes, index: int) -> bytes:
        return chunk


def is_gcm_chunk_stream(storage_path) -> bool:
    """Cheap, non-decrypting peek: True iff the file begins with the GCM chunked-stream
    magic + version. Legacy Fernet streams start with a 4-byte chunk length (no magic),
    so they return False and route to decrypt_chunk_stream."""
    prefix_len = len(GCM_STREAM_MAGIC) + 1
    try:
        with open(storage_path, 'rb') as f:
            head = f.read(prefix_len)
    except OSError as e:
        # A transient read failure is NOT "this is some other format". Swallowing it routed a
        # healthy file to the wrong reader and reported an intact object as damaged -- the exact
        # mislabel this work exists to remove, arriving through the cheapest possible path.
        raise EncryptionError(f"Could not identify the stored format: {e}")
    return (len(head) == prefix_len
            and head[:len(GCM_STREAM_MAGIC)] == GCM_STREAM_MAGIC
            and head[len(GCM_STREAM_MAGIC)] in (GCM_STREAM_VERSION, GCM_STREAM_VERSION_V2))


def decrypt_gcm_chunk_stream(file_handle, vault_id, file_id) -> bytes:
    """Decrypt an AES-256-GCM chunked stream, authenticating each chunk against its
    per-chunk AAD (vault_id, file_id, index). Raises EncryptionError on any mismatch —
    e.g. a blob swapped in from another file/vault (file_id/vault_id differ) or reordered
    chunks (index differs)."""
    header = file_handle.read(len(_GCM_STREAM_HEADER))
    if (len(header) < len(_GCM_STREAM_HEADER)
            or header[:len(GCM_STREAM_MAGIC)] != GCM_STREAM_MAGIC):
        raise EncryptionError("Not a valid AES-GCM chunk stream")
    version = header[len(GCM_STREAM_MAGIC)]
    if version not in (GCM_STREAM_VERSION, GCM_STREAM_VERSION_V2):
        # Deliberately distinct from the malformed case above. "This file was written by a newer
        # build, update this deployment" and "this file is damaged, restore it" are different
        # instructions, and an operator given the wrong one acts on the wrong thing.
        raise EncryptionError(
            f"Unsupported at-rest format version 0x{version:02x}; this build reads "
            f"0x{GCM_STREAM_VERSION:02x} and 0x{GCM_STREAM_VERSION_V2:02x}")
    write_id = b''
    if version == GCM_STREAM_VERSION_V2:
        # The v2 header is longer than the v1 one by the write id, so it is read in two parts:
        # the shared prefix decides the version, and only then is the remainder known.
        write_id = file_handle.read(_WRITE_ID_SIZE)
        if len(write_id) != _WRITE_ID_SIZE:
            raise EncryptionError("Truncated header")
    if version == GCM_STREAM_VERSION_V2 and header[len(GCM_STREAM_MAGIC) + 1:] != b'\x00\x00':
        # Promoted to a real channel by this version: a future format may give the reserved bytes
        # meaning, and a reader that ignored them would silently misread such a file.
        raise EncryptionError("Reserved header bytes are not zero")

    aesgcm = AESGCM(_gcm_stream_subkey(vault_id, file_id))
    out = []
    index = 0
    total = 0
    terminated = False
    try:
        while True:
            length_header = file_handle.read(4)
            if not length_header or len(length_header) < 4:
                break
            rec_len = struct.unpack('>I', length_header)[0]

            if version == GCM_STREAM_VERSION_V2 and rec_len == _TERMINAL_MARKER:
                # Exactly 28 bytes, not "the rest of the file". Reading to EOF here would make the
                # trailing-bytes check below unreachable and would misreport appended junk as a
                # corrupt tag.
                record = file_handle.read(_GCM_NONCE_SIZE + 16)
                if len(record) != _GCM_NONCE_SIZE + 16:
                    raise EncryptionError("Truncated terminal record")
                aad = _terminal_aad_v2(vault_id, file_id, write_id, index, total)
                aesgcm.decrypt(record[:_GCM_NONCE_SIZE], record[_GCM_NONCE_SIZE:], aad)
                terminated = True
                break

            # Every bound is checked BEFORE the read. The reader this replaces allocated first and
            # discovered the problem second, which is how a 48-byte file reaches a 4 GiB read.
            floor = (MIN_RECORD_BYTES if version == GCM_STREAM_VERSION_V2
                     else MIN_RECORD_BYTES_V1)
            if rec_len < floor or rec_len > MAX_RECORD_BYTES:
                raise EncryptionError("Record length outside the permitted range")
            if index >= MAX_RECORDS:
                raise EncryptionError("Too many records in encrypted file")

            record = file_handle.read(rec_len)
            if len(record) != rec_len:
                raise EncryptionError("Incomplete chunk in encrypted file")
            nonce, ct = record[:_GCM_NONCE_SIZE], record[_GCM_NONCE_SIZE:]
            aad = (_chunk_stream_aad_v2(vault_id, file_id, write_id, index)
                   if version == GCM_STREAM_VERSION_V2
                   else _chunk_stream_aad(vault_id, file_id, index))
            plain = aesgcm.decrypt(nonce, ct, aad)
            out.append(plain)
            total += len(plain)
            index += 1

        if version == GCM_STREAM_VERSION_V2:
            if not terminated:
                # The clause the version bump exists for. Without it a file cut short decrypts
                # perfectly up to the cut and nothing says so.
                raise EncryptionError("Encrypted file ended without a terminal record")
            if file_handle.read(1):
                raise EncryptionError("Trailing bytes after the terminal record")
    except EncryptionError:
        raise
    except Exception as e:
        raise EncryptionError(f"Failed to decrypt AES-GCM chunk stream: {e}")
    return b''.join(out)


class GcmChunkStreamReader:
    """Reads a chunked at-rest stream without ever holding the whole plaintext.

    The whole-file reader this exists beside decrypts every record into a list and joins it, which
    costs about twice the file. Measured on 128 MB: 267.9 MB.

    The reader is built in two parts. Construction performs a **walk**: it reads each record's
    4-byte length prefix and steps over the body without reading it. That is enough to learn the
    record count and the total plaintext length, because a record's length field covers nonce,
    ciphertext and tag, so its plaintext length is `rec_len - 28`. Those two numbers are exactly
    what the 0x20 terminal's AAD binds -- so **the terminal is authenticated before anything is
    decrypted**, and truncation, substitution, reordering, a missing terminal and trailing bytes
    all become failures that happen before a caller has emitted a single byte.

    What the walk cannot see is an individual record's own tag: flipping bytes inside a body leaves
    the framing intact. That is the one failure that remains late, and callers have to be built for
    it.
    """

    def __init__(self, file_handle, vault_id, file_id):
        self._fh = file_handle
        self._vault_id = vault_id
        self._file_id = file_id

        try:
            stat = os.fstat(file_handle.fileno())
        except OSError as exc:
            raise EncryptionError(f"Failed to read file: {exc}")
        self._size = stat.st_size
        # A live blob cannot be opened by path with a link count of zero, so this is only ever 1
        # or more here; `_object_changed` looks for it reaching zero.
        self._nlink = stat.st_nlink

        # Every read below is POSITIONAL, through `_read_at`. Reading through the handle would go
        # through its buffer, and that buffer is 128 KiB: seeking between length prefixes discards
        # it and the next 4-byte read refills it, so the walk would pull 128 KiB from the device
        # per record -- 128 MiB of I/O to walk a 1 GB file, to read 4 KiB of prefixes. It would
        # also serve a small file's records out of a buffer filled before an overwrite, so a blob
        # replaced underneath a reader would go unnoticed.
        #
        # The descriptor is fetched per read rather than cached. A descriptor NUMBER is only
        # meaningful while its handle is open: if a caller closes the handle, the number is
        # recycled and the next positional read returns some unrelated file's bytes into the
        # decrypt path.
        header = self._read_at(0, len(_GCM_STREAM_HEADER))
        if (len(header) < len(_GCM_STREAM_HEADER)
                or header[:len(GCM_STREAM_MAGIC)] != GCM_STREAM_MAGIC):
            raise EncryptionError("Not a valid AES-GCM chunk stream")
        self._version = header[len(GCM_STREAM_MAGIC)]
        if self._version not in (GCM_STREAM_VERSION, GCM_STREAM_VERSION_V2):
            raise EncryptionError(
                f"Unsupported at-rest format version 0x{self._version:02x}; this build reads "
                f"0x{GCM_STREAM_VERSION:02x} and 0x{GCM_STREAM_VERSION_V2:02x}")

        self._write_id = b''
        if self._version == GCM_STREAM_VERSION_V2:
            # The header is 28 bytes for 0x20 and 12 for 0x10. Sizing it from the version is not
            # optional: starting the walk at 12 on a 0x20 file reads the first four bytes of the
            # write id as a length prefix and rejects every valid file.
            self._write_id = self._read_at(len(_GCM_STREAM_HEADER), _WRITE_ID_SIZE)
            if len(self._write_id) != _WRITE_ID_SIZE:
                raise EncryptionError("Truncated header")
            if header[len(GCM_STREAM_MAGIC) + 1:] != b'\x00\x00':
                raise EncryptionError("Reserved header bytes are not zero")

        self._data_start = (_GCM_STREAM_HEADER_V2_SIZE
                            if self._version == GCM_STREAM_VERSION_V2
                            else len(_GCM_STREAM_HEADER))
        self._aesgcm = AESGCM(_gcm_stream_subkey(vault_id, file_id))
        # One 4-byte entry per record. Deliberately not a list of tuples of (index, file offset,
        # plaintext offset, length): the index position IS the record number and both offsets are
        # prefix sums, so the tuple form stores four numbers where one is needed. At the record
        # count this format permits that is the difference between 8 MiB and 368 MiB, and this is
        # held per open reader.
        self._lengths = array('I')
        self._total_length = 0
        # Built by the random-access path only; a sequential read never touches either.
        self._plain_cum = None
        self._cache = []
        self.records_kept = 2           # see _cached_record
        self._walk()

    # -- positional reads -------------------------------------------------------

    def _read_at(self, offset: int, size: int) -> bytes:
        """Exactly `size` bytes from `offset`, without disturbing or consulting any buffer.

        `os.pread` is one syscall and does not move the file position, so concurrent readers on one
        descriptor cannot interfere -- which the SFTP path will need.

        Windows has no `pread`. The fallback is the same operation in two calls, but it goes
        through the handle's buffer and therefore inherits everything described above: on a small
        file it can serve records that were read before the blob changed underneath it. That is
        tolerable only because it is never the deployment platform, and it is why several tests
        covering concurrent modification are POSIX-only.
        """
        if hasattr(os, "pread"):
            try:
                fd = self._fh.fileno()
            except (OSError, ValueError) as exc:
                # ValueError is what a closed handle raises, and it is not an OSError.
                raise EncryptionError(f"Failed to read file: {exc}")
            out = b''
            while len(out) < size:
                piece = os.pread(fd, size - len(out), offset + len(out))
                if not piece:
                    break
                out += piece
            return out
        try:
            self._fh.seek(offset)
            return self._fh.read(size)
        except (OSError, ValueError) as exc:
            raise EncryptionError(f"Failed to read file: {exc}")

    # -- the walk ---------------------------------------------------------------

    def _walk(self):
        """Read every length prefix, step over every body, and verify the terminal.

        Bodies are never read here, so this is not a second pass over the data. Truncation is
        caught arithmetically against the size taken at construction rather than by seeking and
        discovering a short read -- a seek past the end of a file succeeds silently, which would
        make a truncated final record invisible.
        """
        pos = self._data_start
        terminated = False
        floor = (MIN_RECORD_BYTES if self._version == GCM_STREAM_VERSION_V2
                 else MIN_RECORD_BYTES_V1)

        while pos + 4 <= self._size:
            length_header = self._read_at(pos, 4)
            if len(length_header) < 4:
                break
            rec_len = struct.unpack('>I', length_header)[0]

            if self._version == GCM_STREAM_VERSION_V2 and rec_len == _TERMINAL_MARKER:
                terminal_len = _GCM_NONCE_SIZE + 16
                if pos + 4 + terminal_len > self._size:
                    raise EncryptionError("Truncated terminal record")
                record = self._read_at(pos + 4, terminal_len)
                if len(record) != terminal_len:
                    raise EncryptionError("Truncated terminal record")
                aad = _terminal_aad_v2(self._vault_id, self._file_id, self._write_id,
                                       len(self._lengths), self._total_length)
                try:
                    self._aesgcm.decrypt(record[:_GCM_NONCE_SIZE], record[_GCM_NONCE_SIZE:], aad)
                except Exception:
                    # The count and length are AAD inputs, not values read out of the terminal, so
                    # a successful decrypt IS the check that the walk's numbers are the writer's.
                    self._raise_for_failure("Encrypted file failed terminal authentication")
                terminated = True
                pos += 4 + terminal_len
                break

            # Bounds before anything is trusted, so a corrupt length cannot make the walk
            # expensive. The floor is version-dependent: 0x10 permits a zero-plaintext record and a
            # frozen release fixture contains one.
            if rec_len < floor or rec_len > MAX_RECORD_BYTES:
                self._raise_for_failure("Record length outside the permitted range")
            if len(self._lengths) >= MAX_RECORDS:
                raise EncryptionError("Too many records in encrypted file")
            if pos + 4 + rec_len > self._size:
                self._raise_for_failure("Incomplete chunk in encrypted file")

            self._lengths.append(rec_len)
            self._total_length += rec_len - _GCM_NONCE_SIZE - 16
            pos += 4 + rec_len

        if self._version == GCM_STREAM_VERSION_V2:
            if not terminated:
                self._raise_for_failure("Encrypted file ended without a terminal record")
            if pos != self._size:
                self._raise_for_failure("Trailing bytes after the terminal record")
        # 0x10 has no terminal and no strict EOF. A stray partial length prefix at the end is
        # ignored, exactly as the whole-file reader ignores it -- this reader must not reject a
        # file the reader it replaces accepts.

    # -- what the walk learned --------------------------------------------------

    @property
    def total_length(self) -> int:
        """Total plaintext bytes. For 0x20 this is authenticated by the terminal."""
        return self._total_length

    @property
    def record_count(self) -> int:
        return len(self._lengths)

    @property
    def version(self) -> int:
        return self._version

    @property
    def length_is_authenticated(self) -> bool:
        """True only for 0x20. 0x10 has no terminal, so its length is derived but unsigned."""
        return self._version == GCM_STREAM_VERSION_V2

    # -- reading ----------------------------------------------------------------

    def _raise_for_failure(self, message: str):
        """Raise, having first asked whether the object was replaced rather than damaged.

        Used by the walk as well as by record decryption. The walk is where truncation, a missing
        terminal and a failed terminal authentication all land, and those are exactly what a
        concurrent delete produces -- so attributing only at record level would leave the entire
        open-to-first-byte window reporting routine deletes as tampering.
        """
        if self._object_changed():
            raise ObjectChangedDuringRead(
                "The stored file was replaced or deleted while it was being read")
        raise EncryptionError(message)

    def _object_changed(self) -> bool:
        """Has the blob been unlinked under this descriptor since it was opened?

        `st_nlink == 0` and nothing else. It is exact for this codebase -- a delete and a same-name
        replacement both unlink the old blob -- and it has no false positives: a live blob cannot
        be opened by path with a link count of zero.

        Two weaker signals were tried and rejected. Comparing the link count for *inequality* fires
        on an unrelated hard link, and comparing modification times fires on any tool that restores
        an mtime; both would report tampering as a routine delete, which silences the alarm instead
        of dulling it. Modification time is also unusable on its own merits: the container
        filesystem here has 10 ms granularity, and the shred runs immediately after the commit, so
        whether an overwrite moved the timestamp is a question about the filesystem rather than
        about the file.

        The cost is that an overwrite not yet followed by its unlink reports as an integrity
        failure. That is the safe direction: a spurious integrity alarm is noise, a spurious "it
        was only a delete" is a missed one.
        """
        try:
            return os.fstat(self._fh.fileno()).st_nlink == 0
        except (OSError, ValueError):
            # A closed or unusable descriptor is not evidence either way; do not claim a
            # replacement on the strength of it.
            return False

    def _decrypt_at(self, index: int, offset: int) -> bytes:
        rec_len = self._lengths[index]
        record = self._read_at(offset + 4, rec_len)
        if len(record) != rec_len:
            self._raise_for_failure("Incomplete chunk in encrypted file")
        aad = (_chunk_stream_aad_v2(self._vault_id, self._file_id, self._write_id, index)
               if self._version == GCM_STREAM_VERSION_V2
               else _chunk_stream_aad(self._vault_id, self._file_id, index))
        try:
            # A view: a slice would be a second copy of the record while the third is made.
            return self._aesgcm.decrypt(record[:_GCM_NONCE_SIZE], memoryview(record)[_GCM_NONCE_SIZE:], aad)
        except Exception:
            # The one failure the walk cannot pre-empt. Attribute it before calling it corruption:
            # an ordinary delete racing an ordinary read arrives here looking identical.
            self._raise_for_failure("Failed to decrypt AES-GCM chunk stream")

    # -- random access -----------------------------------------------------------

    def _plaintext_offsets(self):
        """Cumulative plaintext offsets, one per record plus a total. Built once, on demand.

        Only the random-access path needs this, so a sequential download never pays for it.

        Deriving the FILE offset from it needs no second array: a record occupies its 4-byte length
        prefix plus a 12-byte nonce plus its ciphertext plus a 16-byte tag, so its length field is
        always its plaintext length plus 28, and

            file_offset(i) = data_start + 32 * i + plaintext_offset(i)

        which is exact for both retained versions because both use the same nonce and tag sizes.
        Storing the file offsets as well would double an array that is already the largest thing
        this object holds.
        """
        if self._plain_cum is None:
            cum = array('Q')
            cum.append(0)
            total = 0
            for length in self._lengths:
                total += length - _GCM_NONCE_SIZE - 16
                cum.append(total)
            self._plain_cum = cum
        return self._plain_cum

    def _record_at(self, plaintext_offset: int) -> int:
        """Index of the record containing `plaintext_offset`."""
        cum = self._plaintext_offsets()
        return bisect.bisect_right(cum, plaintext_offset) - 1

    def _cached_record(self, index: int) -> bytes:
        """Decrypt record `index`, reusing the last two.

        The cache is not an optimisation. Clients read sequentially in small requests -- 32 KiB is
        typical -- so a 1 MiB record covers about thirty of them, and without a cache each of those
        reads decrypts the same record from scratch. Two entries rather than one, so that a read
        spanning a boundary does not evict the record the next read will want. A reader that only
        goes forward (``records_kept`` 1) wants none but the last.
        """
        for cached_index, plain in self._cache:
            if cached_index == index:
                return plain
        cum = self._plaintext_offsets()
        plain = None                    # the one looked at last; and room is made before the next is read
        del self._cache[:max(0, len(self._cache) + 1 - self.records_kept)]
        plain = self._decrypt_at(index, self._data_start + 32 * index + cum[index])
        self._cache.append((index, plain))
        return plain

    def read_range(self, offset: int, length: int) -> bytes:
        """Plaintext bytes `[offset, offset + length)`, decrypting only the records they touch.

        Past the end returns empty; a request straddling the end returns what exists. Both match
        what a caller slicing a whole-file buffer would have got.
        """
        if length <= 0 or offset < 0:
            return b''
        cum = self._plaintext_offsets()
        total = cum[-1]
        if offset >= total:
            return b''
        end = min(offset + length, total)

        out = bytearray()
        index = self._record_at(offset)
        while len(out) < end - offset and index < len(self._lengths):
            start_in_record = max(0, offset - cum[index])
            wanted = (end - offset) - len(out)
            out += memoryview(self._cached_record(index))[start_in_record:start_in_record + wanted]
            index += 1
        return bytes(out)

    def records(self):
        """Yield each record's plaintext in order, holding none of them: a name for it would keep it while the next is
        read."""
        offset = self._data_start
        for index in range(len(self._lengths)):
            at, offset = offset, offset + 4 + self._lengths[index]
            yield self._decrypt_at(index, at)


# --- Filename / MIME encryption at rest (Standard vaults) -------------------
# Names/MIME were stored plaintext. Encrypt them at rest under the SAME deployment
# secret that protects file CONTENT (the vault password is only an access gate, not the
# content key — see the SFTP design), so the server can always derive these keys and
# backfill is EAGER for every vault (no password needed, no lazy migration).
#
#  * Per-OBJECT cipher key: HKDF(name-root, vault_id||obj_id) -> AES-256-GCM. Names are
#    short, so each (filename, mime) is a single GCM blob with AAD = field||vault||obj.
#  * Per-VAULT blind index: HMAC(name) under a per-vault key, so the same name in a vault
#    maps to the same digest. This preserves the server-side EXACT-match the app relies
#    on (SFTP path resolution, no-clobber, rename uniqueness, dedup) without storing the
#    plaintext. (No server-side substring search exists today, so exact-match suffices.)
# Zero-knowledge vaults are NOT sealed with these server-held keys — their names are
# encrypted IN THE BROWSER under the per-vault DEK (which the server never holds). Such
# blobs are stored verbatim in the SAME enc_name/enc_mime columns but carry the marker
# prefix below so the server can tell them apart and never tries (and fails) to decrypt
# them. The wire format must remain aligned with static/js/ecc_crypto.js.
#
# ZK_NAME_PREFIX MUST match the prefix the browser writes (ecc_crypto.js encryptName):
# enc_name/enc_mime for a ZK object = ZK_NAME_PREFIX + base64(iv||ciphertext+tag).
# v1 ('zk1:') binds AAD vault|field|epoch; v2 ('zk2:') ALSO binds the object id, so a sealed
# name can't be transposed between same-vault/same-epoch objects. Both are valid sealed blobs;
# v1 stays readable (additive migration), new seals are v2.
ZK_NAME_PREFIX = 'zk1:'
ZK_NAME_PREFIX_V2 = 'zk2:'
ZK_NAME_PREFIXES = (ZK_NAME_PREFIX, ZK_NAME_PREFIX_V2)


def is_zk_sealed_name(token) -> bool:
    """True if an enc_name/enc_mime blob was sealed CLIENT-SIDE for a zero-knowledge
    vault (the server has no key for it). Lets the transparent-decrypt load events and
    any server reader skip ZK blobs instead of treating them as server-decryptable.
    Accepts BOTH the v1 (zk1:) and the obj-id-bound v2 (zk2:) formats."""
    return bool(token) and str(token).startswith(ZK_NAME_PREFIXES)


def is_zk_object_bound_name(token) -> bool:
    """True only for the v2 ('zk2:') form, whose AAD also binds the object id.

    Readers accept both forms, because rows sealed before v2 exist and must stay readable.
    WRITERS should require this one: v1 binds vault, field and epoch but not the row, so a v1
    blob can be moved to another row and still authenticate -- which is the transposition v2 was
    introduced to prevent. Accepting v1 on write leaves that binding opt-out at the only boundary
    that could require it.
    """
    return bool(token) and str(token).startswith(ZK_NAME_PREFIX_V2)


def _name_encryption_root():
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-name-enc-key-v1', info=b'filename-mime',
    ).derive(_runtime_settings().encryption_key.encode())


def _name_blind_index_root():
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-name-bi-key-v1', info=b'filename-blind-index',
    ).derive(_runtime_settings().encryption_key.encode())


def _name_object_key(vault_id, obj_id, root: Optional[bytes] = None) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-name-obj-v1',
        info=_uuid_bytes(vault_id) + _uuid_bytes(obj_id),
    ).derive(root or _name_encryption_root())


def _name_field_aad(field: str, vault_id, obj_id) -> bytes:
    return b'dockvault-field:' + field.encode() + b':' + _uuid_bytes(vault_id) + _uuid_bytes(obj_id)


def _opener(root_of, key_of, aad_of, marker: str = ''):
    """Opens sealed fields one after the other: (the ids of the row, the sealed text, the field) -> the text. The key
    that every row's key comes from is derived once, and the key of a row once for its fields that follow each other,
    when the first of them is opened. For the fields of one row, or for the rows of one list while it is made: the keys
    are held by what this returns and by nothing else, so it is kept no longer than that."""
    root = row = aesgcm = None

    def opened(*asked) -> str:
        nonlocal root, row, aesgcm
        *of, token, field = asked
        raw = base64.b64decode(token[len(marker):])
        if of != row:
            root = root or root_of()
            row, aesgcm = of, AESGCM(key_of(*of, root))
        return aesgcm.decrypt(raw[:_GCM_NONCE_SIZE], raw[_GCM_NONCE_SIZE:], aad_of(field, *of)).decode('utf-8')
    return opened


def encrypt_object_field(vault_id, obj_id, plaintext: str, field: str) -> str:
    """Encrypt a small per-object string (filename or MIME) at rest. Returns base64 of
    nonce||ciphertext+tag. `field` ('name'/'mime') is bound via AAD so the two fields of
    one object aren't interchangeable."""
    aesgcm = AESGCM(_name_object_key(vault_id, obj_id))
    nonce = secrets.token_bytes(_GCM_NONCE_SIZE)
    ct = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), _name_field_aad(field, vault_id, obj_id))
    return base64.b64encode(nonce + ct).decode('ascii')


def decrypt_object_field(vault_id, obj_id, token: str, field: str) -> str:
    """Inverse of encrypt_object_field. Raises on tamper / wrong object."""
    return object_fields_opener()(vault_id, obj_id, token, field)


def object_fields_opener():
    """decrypt_object_field for several fields one after the other (_opener)."""
    return _opener(_name_encryption_root, _name_object_key, _name_field_aad)


# --- Note content sealing (personal notes + their public-link snapshots) ---------------------
# Notes (and the frozen snapshot of a public note link) hold title/body in PLAINTEXT at rest. Seal
# them under a per-ROW AES-GCM key (like filenames, but keyed only by the row id -- notes are
# per-account, not per-vault). The value is SELF-DESCRIBING (a marker prefix), so a load-time reader
# and the backfill can tell a sealed value from a legacy plaintext one. A value that merely starts
# with the marker but does not decrypt is treated as plaintext (a user could type the marker text).
_NOTE_SEAL_PREFIX = 'nenc1:'


def _note_encryption_root():
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-note-enc-key-v1', info=b'note-title-body',
    ).derive(_runtime_settings().encryption_key.encode())


def _note_object_key(row_id, root: Optional[bytes] = None) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-note-obj-v1', info=_uuid_bytes(row_id),
    ).derive(root or _note_encryption_root())


def _note_field_aad(field: str, row_id) -> bytes:
    return b'dockvault-note-field:' + field.encode() + b':' + _uuid_bytes(row_id)


def is_note_sealed(value) -> bool:
    """True if `value` carries the sealed-note marker (so read-old can tell it from plaintext). Marker
    presence alone is not proof of a valid seal -- callers that must be certain also try to decrypt."""
    return isinstance(value, str) and value.startswith(_NOTE_SEAL_PREFIX)


def encrypt_note_field(row_id, plaintext: str, field: str) -> str:
    """Seal a note title/body (or a link snapshot field) at rest: marker + base64(nonce||ct+tag).
    `field` ('title'/'body'/'title_snapshot'/'body_snapshot') is bound via AAD to the row id, so a
    field cannot be swapped and a value cannot be transposed onto a different row."""
    aesgcm = AESGCM(_note_object_key(row_id))
    nonce = secrets.token_bytes(_GCM_NONCE_SIZE)
    ct = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), _note_field_aad(field, row_id))
    return _NOTE_SEAL_PREFIX + base64.b64encode(nonce + ct).decode('ascii')


def decrypt_note_field(row_id, token: str, field: str) -> str:
    """Inverse of encrypt_note_field (`token` includes the marker). Raises on tamper / wrong row /
    a marker-prefixed value that is not actually a seal."""
    return note_fields_opener()(row_id, token, field)


def note_fields_opener():
    """decrypt_note_field for several fields one after the other (_opener)."""
    return _opener(_note_encryption_root, _note_object_key, _note_field_aad, _NOTE_SEAL_PREFIX)




# --- Chat text sealing ------------------------------------------------------------------------------
# A chat message's text, a group's name, an attachment's name and type (app/core/chat.py) and a secure room's name
# (app/core/rooms.py) are sealed at rest under
# a key of their own, derived from ENCRYPTION_KEY with a chat label: HKDF(chat-root, row id) -> AES-256-GCM, with the
# field and the row bound in the AAD, so a value cannot be moved to another row or field. Self-describing (a marker
# prefix); a value without it is never read as text. Rotating ENCRYPTION_KEY must re-seal these fields.
_CHAT_SEAL_PREFIX = 'chenc1:'
CHAT_FIELDS = frozenset({'body', 'title', 'meta', 'room_name'})


def _chat_encryption_root():
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-chat-enc-key-v1', info=b'chat-text',
    ).derive(_runtime_settings().encryption_key.encode())


def _chat_object_key(row_id) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-chat-obj-v1', info=_uuid_bytes(row_id),
    ).derive(_chat_encryption_root())


def _chat_field_aad(field: str, row_id) -> bytes:
    if field not in CHAT_FIELDS:
        raise ValueError(f"unknown chat field {field!r}")
    return b'dockvault-chat-field:' + field.encode() + b':' + _uuid_bytes(row_id)


def is_chat_sealed(value) -> bool:
    return isinstance(value, str) and value.startswith(_CHAT_SEAL_PREFIX)


def encrypt_chat_field(row_id, plaintext: str, field: str) -> str:
    """Seal chat text at rest: marker + base64(nonce||ct+tag), the field and row bound in the AAD."""
    aad = _chat_field_aad(field, row_id)
    aesgcm = AESGCM(_chat_object_key(row_id))
    nonce = secrets.token_bytes(_GCM_NONCE_SIZE)
    ct = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), aad)
    return _CHAT_SEAL_PREFIX + base64.b64encode(nonce + ct).decode('ascii')


def decrypt_chat_field(row_id, token: str, field: str) -> str:
    """Inverse of encrypt_chat_field. Raises on a value without the marker, tamper, a wrong row or a wrong field."""
    if not is_chat_sealed(token):
        raise ValueError("not a sealed chat value")
    aad = _chat_field_aad(field, row_id)
    raw = base64.b64decode(token[len(_CHAT_SEAL_PREFIX):])
    nonce, ct = raw[:_GCM_NONCE_SIZE], raw[_GCM_NONCE_SIZE:]
    aesgcm = AESGCM(_chat_object_key(row_id))
    return aesgcm.decrypt(nonce, ct, aad).decode('utf-8')


# --- The server's copy of an item's key --------------------------------------------------------------
# An item sealed in the browser has a key of its own; where the vault may read it too, the browser hands the server that
# key, and app/core/readers.py keeps it sealed: HKDF(item-key-root, item id) -> AES-256-GCM. The AAD binds the kind of
# item, its id, its number (the revision), who holds the copy and the SHA-384 of the sealed text it opens, taken here
# from the text itself: a copy moved to another row, or put beside another text, does not open. Self-describing (a
# marker prefix). Rotating ENCRYPTION_KEY must re-seal these keys.
_ITEM_KEY_PREFIX = 'ikey1:'


def _item_key_object_key(item_id) -> bytes:
    root = HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-item-key-enc-key-v1', info=b'item-key',
    ).derive(_runtime_settings().encryption_key.encode())
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-item-key-obj-v1', info=_uuid_bytes(item_id),
    ).derive(root)


def _item_key_aad(text: bytes, kind: str, item_id, number: int, holder: str) -> bytes:
    for word in (kind, holder):
        if not (word.isascii() and word.isidentifier()):
            raise ValueError(f"not a name a copy can be bound to: {word!r}")
    return (b'dockvault-item-key:' + kind.encode() + b':' + holder.encode() + b':' + _uuid_bytes(item_id)
            + number.to_bytes(8, 'big') + hashlib.sha384(text).digest())


def seal_item_key(key: bytes, text: bytes, *, kind: str, item_id, number: int, holder: str) -> str:
    """Seal ``key``, which opens the sealed ``text`` of an item: marker + base64(nonce||ct+tag)."""
    nonce = secrets.token_bytes(_GCM_NONCE_SIZE)
    ct = AESGCM(_item_key_object_key(item_id)).encrypt(nonce, key, _item_key_aad(text, kind, item_id, number, holder))
    return _ITEM_KEY_PREFIX + base64.b64encode(nonce + ct).decode('ascii')


def open_item_key(token: str, text: bytes, *, kind: str, item_id, number: int, holder: str) -> bytes:
    """Inverse of seal_item_key. ValueError where the copy does not open, whatever the reason: another ENCRYPTION_KEY,
    another row or text, a changed or cut value."""
    if not (isinstance(token, str) and token.startswith(_ITEM_KEY_PREFIX)):
        raise ValueError("not a sealed key of an item")
    raw = base64.b64decode(token[len(_ITEM_KEY_PREFIX):], validate=True)
    try:
        return AESGCM(_item_key_object_key(item_id)).decrypt(
            raw[:_GCM_NONCE_SIZE], raw[_GCM_NONCE_SIZE:], _item_key_aad(text, kind, item_id, number, holder))
    except InvalidTag:
        raise ValueError("the copy of the key does not open") from None


# --- Compliance case text sealing ------------------------------------------------------------------
# The free text of compliance access (a case's justification, its note to the owner, an objection, the reasons
# given for a rejection, a closing, a release or a revocation, a grant's note, the reason for revealing a name,
# and the address an owner's notice goes to) is sealed at rest under a key of its own, derived from
# ENCRYPTION_KEY with a compliance label: HKDF(case-root, case_id) -> AES-256-GCM, with the field and the row
# bound in the AAD (the construction of encrypt_object_field). A row that is not a case (a grant, a reveal, an
# outbox row) is bound to its own id. A row keyed by two ids (a hold, by case and vault) passes the second as
# ``item_id``. A sealed value is self-describing (a marker prefix); a value without it is never read as
# plaintext. Rotating ENCRYPTION_KEY must re-seal these fields.
_CASE_SEAL_PREFIX = 'cenc1:'
CASE_FIELDS = frozenset({
    'justification', 'owner_note', 'objection', 'reject_reason', 'close_reason', 'release_reason',
    'grant_note', 'grant_reject_reason', 'revoke_reason', 'reveal_reason', 'notice_address',
    'notice_previous_address',
})


def _case_encryption_root():
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-case-enc-key-v1', info=b'compliance-case-text',
    ).derive(_runtime_settings().encryption_key.encode())


def _case_object_key(case_id) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-case-obj-v1', info=_uuid_bytes(case_id),
    ).derive(_case_encryption_root())


def _case_field_aad(field: str, case_id, item_id) -> bytes:
    if field not in CASE_FIELDS:
        raise ValueError(f"{field!r} is not a sealed compliance field")
    aad = b'dockvault-case-field:' + field.encode() + b':' + _uuid_bytes(case_id)
    return aad + (b':' + _uuid_bytes(item_id) if item_id is not None else b'')


def is_case_sealed(value) -> bool:
    """True if ``value`` carries the sealed compliance-text marker."""
    return isinstance(value, str) and value.startswith(_CASE_SEAL_PREFIX)


def seal_case_field(case_id, plaintext: str, field: str, *, item_id=None) -> str:
    """Seal one compliance text ``field`` of the row ``case_id`` (and ``item_id``, for a row keyed by two ids):
    marker + base64(nonce || ciphertext + tag). Raises ValueError for a field not in CASE_FIELDS."""
    if not isinstance(plaintext, str):
        raise TypeError("a sealed compliance field is text")
    aad = _case_field_aad(field, case_id, item_id)
    nonce = secrets.token_bytes(_GCM_NONCE_SIZE)
    ct = AESGCM(_case_object_key(case_id)).encrypt(nonce, plaintext.encode('utf-8'), aad)
    return _CASE_SEAL_PREFIX + base64.b64encode(nonce + ct).decode('ascii')


def open_case_field(case_id, token: str, field: str, *, item_id=None) -> str:
    """Inverse of seal_case_field. Raises on another row, another field, a changed value, and a value that is not
    sealed (it is never taken as plaintext)."""
    aad = _case_field_aad(field, case_id, item_id)
    if not is_case_sealed(token):
        raise ValueError("not a sealed compliance field")
    raw = base64.b64decode(token[len(_CASE_SEAL_PREFIX):], validate=True)
    nonce, ct = raw[:_GCM_NONCE_SIZE], raw[_GCM_NONCE_SIZE:]
    return AESGCM(_case_object_key(case_id)).decrypt(nonce, ct, aad).decode('utf-8')


def name_blind_index(vault_id, name: str) -> str:
    """Deterministic per-vault HMAC-SHA256 of an EXACT name, for server-side equality
    lookup without storing plaintext. Same (vault_id, name) -> same hex digest."""
    key = HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-name-bi-vault-v1', info=_uuid_bytes(vault_id),
    ).derive(_name_blind_index_root())
    return hmac.new(key, name.encode('utf-8'), hashlib.sha256).hexdigest()


# --- In-flight upload markers ------------------------------------------------
# An SFTP write-open publishes an EPHEMERAL Redis marker so the web listing can show "uploading by
# <member>" and a second upload of the SAME final name in the same folder is refused. The marker
# carries the FINAL filename ENCRYPTED (no cleartext name ever reaches Redis) under the vault's
# existing at-rest filename key (_name_encryption_root), and the Redis sub-key is a DETERMINISTIC
# KEYED hash of (vault, folder, name) so the marker doubles as the lock. Both the ciphertext AAD and
# the lock index bind (vault, folder), so a marker cannot be replayed into another folder and two
# folders never share a lock slot. A NULL folder (vault root) folds to the same zero-UUID sentinel
# the DB uniqueness index uses.
_UPLOAD_MARKER_ROOT_FOLDER = uuid.UUID('00000000-0000-0000-0000-000000000000')


def _marker_folder(folder_id):
    return folder_id if folder_id is not None else _UPLOAD_MARKER_ROOT_FOLDER


def _marker_name_key(vault_id, folder_id) -> bytes:
    # Off the SAME root as file names ("the vault's existing at-rest filename key"), then bound to
    # (vault, folder) so a marker blob only decrypts in the folder it was sealed for.
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-upload-marker-v1',
        info=_uuid_bytes(vault_id) + _uuid_bytes(_marker_folder(folder_id)),
    ).derive(_name_encryption_root())


def _marker_name_aad(vault_id, folder_id) -> bytes:
    return (b'dockvault-upload-marker-aad:'
            + _uuid_bytes(vault_id) + _uuid_bytes(_marker_folder(folder_id)))


def encrypt_upload_marker_name(vault_id, folder_id, name: str) -> str:
    """Seal an in-flight upload's FINAL filename for its Redis marker: base64(nonce||ct+tag), under
    the vault filename key with AAD bound to (vault, folder). No cleartext name ever reaches Redis."""
    aesgcm = AESGCM(_marker_name_key(vault_id, folder_id))
    nonce = secrets.token_bytes(_GCM_NONCE_SIZE)
    ct = aesgcm.encrypt(nonce, name.encode('utf-8'), _marker_name_aad(vault_id, folder_id))
    return base64.b64encode(nonce + ct).decode('ascii')


def decrypt_upload_marker_name(vault_id, folder_id, token: str) -> str:
    """Inverse of encrypt_upload_marker_name. Raises on tamper or on a marker sealed for a different
    (vault, folder) -- the AAD binding is what refuses a replay into another folder."""
    raw = base64.b64decode(token)
    nonce, ct = raw[:_GCM_NONCE_SIZE], raw[_GCM_NONCE_SIZE:]
    aesgcm = AESGCM(_marker_name_key(vault_id, folder_id))
    return aesgcm.decrypt(nonce, ct, _marker_name_aad(vault_id, folder_id)).decode('utf-8')


def upload_marker_lock_index(vault_id, folder_id, name: str) -> str:
    """Deterministic KEYED hash of (vault, folder, final-name) -- the marker/lock Redis sub-key. Same
    (vault, folder, name) -> same digest (so a second same-name upload collides on it), keyed so the
    digest is neither the plaintext name nor an unkeyed hash anyone could recompute from a guess."""
    key = HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-upload-marker-bi-v1',
        info=_uuid_bytes(vault_id) + _uuid_bytes(_marker_folder(folder_id)),
    ).derive(_name_blind_index_root())
    return hmac.new(key, name.encode('utf-8'), hashlib.sha256).hexdigest()


def _content_mac_key(file_id) -> bytes:
    """Per-file HMAC key for the content MAC, derived from the deployment root key."""
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b'dockvault-content-mac-v1', info=_uuid_bytes(file_id),
    ).derive(_runtime_settings().encryption_key.encode())


def content_mac(file_id, checksum_sha256: str) -> str:
    """A KEYED tag over a file's content, for use as its entity tag (ETag).

    The plaintext SHA-256 of a file's content used to be its ETag, which let anyone who could
    request the file confirm whether it holds specific known content: hash a candidate, compare the
    tag. This is HMAC-SHA256 of that checksum under a per-file key, so the tag stays a stable,
    unique-per-version identifier (same content on the same file -> same tag; a same-name
    replacement changes the file id and/or the checksum, so the tag changes and a resume's If-Range
    correctly mismatches) but cannot be reproduced or predicted without the deployment key. Per-file
    keying also stops two files with identical content from sharing a tag.

    Deterministic from (file_id, checksum_sha256), so a row written before the stored column existed
    derives the SAME value on read -- no backfill, and legacy rows stop leaking their plaintext
    checksum through the ETag too. The plaintext checksum itself is untouched: it stays the server's
    internal integrity verifier, never exposed.
    """
    return hmac.new(_content_mac_key(file_id), (checksum_sha256 or '').encode('ascii'),
                    hashlib.sha256).hexdigest()


def vault_password_fingerprint(password_hash: str) -> str:
    """A stable, non-reversible fingerprint of a vault's stored password hash.

    Captured when a temporary credential proves a vault's password, and re-checked on
    every SFTP access. If the vault's password is later added, changed, or rotated, its
    stored hash string changes, this fingerprint no longer matches, and the credential's
    standing proof is void — so SFTP tracks the live password exactly as the web's
    per-request check does (no proof frozen at mint outliving a rotation)."""
    return hashlib.sha256((password_hash or "").encode()).hexdigest()


class SecurityError(Exception):
    """Base exception for security-related errors."""
    pass


class PasswordHashingError(SecurityError):
    """Exception raised when password hashing fails."""
    pass


class PasswordVerificationError(SecurityError):
    """Exception raised when password verification fails."""
    pass


class EncryptionError(SecurityError):
    """Exception raised when encryption operations fail."""
    pass


class ObjectChangedDuringRead(EncryptionError):
    """The stored blob was replaced or deleted while it was being read.

    Separate from a plain :class:`EncryptionError` because the two mean opposite things: one is a
    damaged or tampered object, the other is an ordinary delete racing an ordinary read. Reporting
    the second as the first trains an operator to ignore the alarm that matters.

    It *subclasses* EncryptionError rather than standing alone so that a caller which does not know
    about it still handles it. Every handler of the reader this replaces catches EncryptionError,
    and a bare Exception here would escape all of them as an unhandled server error the moment a
    file is deleted mid-download. Callers that want the distinction catch this first.
    """


# Password Hashing Functions
def hash_password(password: str) -> str:
    """
    Hash a password using Argon2.
    
    Args:
        password: Plain text password to hash
        
    Returns:
        Hashed password string
        
    Raises:
        PasswordHashingError: If hashing fails
    """
    # The hash takes 64 MiB while it runs: it waits for its turn (app/core/hash_slots.py), outside the try so that
    # a turn that did not come is the busy answer, not a failed hash.
    with hash_slots.turn():
        try:
            return password_hasher.hash(password)
        except Exception as e:
            raise PasswordHashingError(f"Failed to hash password: {str(e)}")


def hash_nobody_knows() -> str:
    """What is stored for an account whose password nobody knows, its owner included: an Argon2 hash with the hasher's
    own settings whose salt and result are random bytes, made for one account. No password was ever hashed for it, and
    finding one that matches means guessing 256 random bits. A check against it takes as long as every check, needs
    its turn as every check does, and says no.

    Made without hashing, it needs no 64 MiB and no turn (app/core/hash_slots.py): it is made where the account is
    written, under its locks, and a hash there could wait for its turn while others wait for those locks."""
    def text(size: int) -> str:
        return base64.b64encode(secrets.token_bytes(size)).decode("ascii").rstrip("=")
    h = password_hasher
    return (f"$argon2{h.type.name.lower()}$v=19$m={h.memory_cost},t={h.time_cost},p={h.parallelism}"
            f"${text(h.salt_len)}${text(h.hash_len)}")


def verify_password(password: str, password_hash: str) -> bool:
    """
    Verify a password against its hash.
    
    Args:
        password: Plain text password to verify
        password_hash: Hashed password to verify against
        
    Returns:
        True if password matches, False otherwise
    """
    return password_matches(password, password_hash) is True


def password_matches(password: str, password_hash: str) -> Optional[bool]:
    """True when ``password`` is the one hashed, False when it is another, and None when that could not be told:
    no memory for the hash at that moment, a stored hash that cannot be read, something sent that is no text. A
    caller that keeps a refusal keeps False only; None may be True a moment later."""
    # Its turn (app/core/hash_slots.py) is taken outside the try: a turn that did not come is the busy answer, never
    # a wrong password.
    with hash_slots.turn():
        try:
            password_hasher.verify(password_hash, password)

            # Whether a hash is made again is not decided here: where a caller owns the account's row, it
            # asks password_needs_upward_rehash, which says yes only upward (app/core/password_rehash.py).
            # This check stays as it was, so what this function answers does not change.
            if password_hasher.check_needs_rehash(password_hash):
                pass

            return True
        except VerifyMismatchError:
            return False
        except Exception:  # noqa: BLE001 -- not a mismatch: it says nothing about the password
            return None


def rehash_raises_cost(stored_hash: str, *, time_cost: int, memory_cost: int, memory_floor: int) -> bool:
    """Whether hashing a password again with ``time_cost`` passes over ``memory_cost`` KiB costs more than the
    stored hash it matched. Pure: it reads only its arguments.

    The cost is memory times passes (m x t), compared as one number, so a setting that trades passes for
    memory at a higher cost is upward and one that costs less is not, whatever shape either hash has; a
    stored hash with other lanes (p) is compared on m x t too, and the new hash takes the hasher's lanes.
    Higher only, never equal: a hash of equal or higher cost is left as it is, so going back to a release
    with cheaper settings never rewrites a hash down, and moving between releases never bounces a hash
    down and up. And never while the configured memory is below ``memory_floor``: a setting under the
    floor is not one to move hashes to. A stored hash this cannot read is left as it is."""
    try:
        stored = extract_parameters(stored_hash)
    except (InvalidHash, ValueError, TypeError):
        return False
    if memory_cost < memory_floor:
        return False
    return memory_cost * time_cost > stored.memory_cost * stored.time_cost


def password_needs_upward_rehash(stored_hash: str) -> bool:
    """rehash_raises_cost for the hasher's own settings; its memory is the floor too, today."""
    return rehash_raises_cost(stored_hash, time_cost=password_hasher.time_cost,
                              memory_cost=password_hasher.memory_cost, memory_floor=password_hasher.memory_cost)


# Temporary Credential Generation
def generate_temporary_credentials() -> Tuple[str, str, str]:
    """
    Generate temporary one-time credentials.
    
    Returns:
        Tuple of (username, credential_string, credential_hash)
    """
    # Generate a unique username for temporary access
    temp_username = f"temp_{uuid.uuid4().hex[:12]}"
    
    # Generate a 16-character alphanumeric password (enhanced security)
    # Using letters (uppercase + lowercase) and digits = 62 characters
    # 16 characters from 62-char alphabet = 62^16 ≈ 4.8×10^28 possibilities
    # (vs 12 chars = 62^12 ≈ 3.2×10^21 possibilities)
    import string
    alphabet = string.ascii_letters + string.digits
    credential_string = ''.join(secrets.choice(alphabet) for _ in range(16))
    
    # Hash the credential for storage (bcrypt - one-way hashing)
    credential_hash = hash_password(credential_string)

    return temp_username, credential_string, credential_hash


def generate_passcode(length: int = 16) -> str:
    """Generate a high-entropy alphanumeric temporary vault passcode.

    The passcode is a second access gate on a password-protected standard vault. Uses the same
    62-char alphabet + secrets.choice as the credential password; the length comes from the admin
    policy (floored at 8, defaulting to 16). A 16-char alphanumeric passcode has ~95 bits of entropy,
    so a generated passcode is strong regardless of the (custom-only) complexity toggles.
    """
    import string
    try:
        n = int(length)
    except (TypeError, ValueError):
        n = 16
    n = max(8, n)
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(n))


def verify_temporary_credential(credential: str, credential_hash: str) -> bool:
    """
    Verify a temporary credential against its hash.
    
    Args:
        credential: Plain text credential to verify
        credential_hash: Hashed credential to verify against
        
    Returns:
        True if credential matches, False otherwise
    """
    return verify_password(credential, credential_hash)


# File Encryption Functions
def encrypt_file_content(content: bytes) -> bytes:
    """
    Encrypt file content using Fernet (AES-128 in CBC mode).
    
    Args:
        content: Plain file content as bytes
        
    Returns:
        Encrypted content as bytes
        
    Raises:
        EncryptionError: If encryption fails
    """
    try:
        return _fernet().encrypt(content)
    except Exception as e:
        raise EncryptionError(f"Failed to encrypt content: {str(e)}")


def encrypt_chunk(chunk: bytes) -> bytes:
    """
    Encrypt a single chunk of data.
    Each chunk is encrypted independently for streaming support.
    
    Args:
        chunk: Chunk of data to encrypt
        
    Returns:
        Encrypted chunk with 4-byte length header
        
    Raises:
        EncryptionError: If encryption fails
    """
    try:
        encrypted = _fernet().encrypt(chunk)
        # Prepend chunk length for streaming decryption (4 bytes, big-endian)
        import struct
        length_header = struct.pack('>I', len(encrypted))
        return length_header + encrypted
    except Exception as e:
        raise EncryptionError(f"Failed to encrypt chunk: {str(e)}")


def decrypt_chunk_stream(file_handle):
    """
    Generator that decrypts chunks from a file handle.
    Reads 4-byte length header, then encrypted chunk, decrypts and yields.
    
    Args:
        file_handle: File handle opened in binary read mode
        
    Yields:
        Decrypted chunks
        
    Raises:
        EncryptionError: If decryption fails
    """
    import struct
    try:
        while True:
            # Read 4-byte length header
            length_header = file_handle.read(4)
            if not length_header or len(length_header) < 4:
                break
            
            chunk_length = struct.unpack('>I', length_header)[0]

            # Bounded BEFORE the read, like the GCM reader. This is the path a 48-byte file uses
            # to reach a 4 GiB allocation: a length field is four attacker-controlled bytes, and
            # this reader used to hand them straight to read(). The ceiling is Fernet's, not the
            # GCM one -- a Fernet token expands its plaintext by base64 plus a 57-byte envelope, so
            # a legitimate record here is genuinely larger than a GCM record of the same chunk.
            if chunk_length < 1 or chunk_length > MAX_FERNET_RECORD_BYTES:
                raise EncryptionError("Record length outside the permitted range")

            # Read encrypted chunk
            encrypted_chunk = file_handle.read(chunk_length)
            if len(encrypted_chunk) != chunk_length:
                raise EncryptionError("Incomplete chunk in encrypted file")
            
            # Decrypt and yield
            decrypted = _fernet().decrypt(encrypted_chunk)
            yield decrypted
    except Exception as e:
        if "Incomplete chunk" in str(e):
            raise
        raise EncryptionError(f"Failed to decrypt chunk: {str(e)}")


def decrypt_file_content(encrypted_content: bytes) -> bytes:
    """
    Decrypt file content using Fernet.
    
    Args:
        encrypted_content: Encrypted file content as bytes
        
    Returns:
        Decrypted content as bytes
        
    Raises:
        EncryptionError: If decryption fails
    """
    try:
        return _fernet().decrypt(encrypted_content)
    except Exception as e:
        raise EncryptionError(f"Failed to decrypt content: {str(e)}")


def encrypt_string(plain_text: str) -> str:
    """
    Encrypt a string value.
    
    Args:
        plain_text: Plain text string
        
    Returns:
        Encrypted string (base64 encoded)
    """
    try:
        encrypted = _fernet().encrypt(plain_text.encode())
        return encrypted.decode()
    except Exception as e:
        raise EncryptionError(f"Failed to encrypt string: {str(e)}")


def decrypt_string(encrypted_text: str) -> str:
    """
    Decrypt an encrypted string value.
    
    Args:
        encrypted_text: Encrypted string (base64 encoded)
        
    Returns:
        Decrypted plain text string
    """
    try:
        decrypted = _fernet().decrypt(encrypted_text.encode())
        return decrypted.decode()
    except Exception as e:
        raise EncryptionError(f"Failed to decrypt string: {str(e)}")


# File Integrity Functions
def calculate_file_checksum(content: bytes) -> str:
    """
    Calculate SHA-256 checksum of file content.
    
    Args:
        content: File content as bytes
        
    Returns:
        Hexadecimal checksum string
    """
    return hashlib.sha256(content).hexdigest()


def verify_file_integrity(content: bytes, expected_checksum: str) -> bool:
    """
    Verify file integrity using checksum.
    
    Args:
        content: File content as bytes
        expected_checksum: Expected SHA-256 checksum
        
    Returns:
        True if checksums match, False otherwise
    """
    actual_checksum = calculate_file_checksum(content)
    return secrets.compare_digest(actual_checksum, expected_checksum)


# JWT Token Functions
def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """
    Create a JWT access token.
    
    Args:
        data: Data to encode in the token
        expires_delta: Optional expiration time delta
        
    Returns:
        Encoded JWT token string
    """
    to_encode = data.copy()
    # The settings this process runs with, before anything below reads them: the surface (and so the audience) is
    # read from them, and until the runtime is started they hold only the defaults (a combined deployment), so a
    # process that mints first (a script, a one-off command) would mint for the wrong surface.
    runtime = _runtime_settings()

    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=runtime.jwt_access_token_expire_minutes)

    to_encode.update({"exp": expire, "iat": datetime.now(timezone.utc)})
    # The surface this token is minted on is its audience, whatever the caller passed: verify_access_token takes
    # it only on a surface of the same kind (app/core/surfaces.py). A combined surface's token carries none.
    from app.core import surfaces
    surface = surfaces.current_surface()
    if not surfaces.mints_tokens(surface):
        raise RuntimeError("no token is minted on a surface app/core/surfaces.py does not know")
    audience = surfaces.token_audience(surface)
    if audience is None:
        to_encode.pop("aud", None)
    else:
        to_encode["aud"] = audience
    # On the administration on demand, the token belongs to the run that minted it and ends no later than the run
    # (app/core/admin_run.py); anywhere else nothing changes.
    from app.core import admin_run
    admin_run.bind(to_encode)

    encoded_jwt = jwt.encode(
        to_encode,
        runtime.jwt_secret_key,
        algorithm=runtime.jwt_algorithm
    )

    return encoded_jwt


# The longest access token verify_access_token will decode. A token this server signs is a few
# hundred characters (about 450 with a 50-character username); even a 255-character username made
# entirely of characters that JSON escapes as surrogate pairs, signed with HS512, stays near 4,500.
# jwt.decode base64-checks and parses the whole string before it can check the signature, so a
# longer token is refused on its length alone, as any other invalid token is, and never reaches the
# library: nobody can make a request cost what decoding a megabyte-long header costs.
MAX_ACCESS_TOKEN_LENGTH = 8192


def verify_access_token(token: str) -> Optional[dict]:
    """
    Verify and decode a JWT access token.

    Every bearer token the web API reads goes through here: the request dependencies, POST
    /api/logout, the live monitor, the rate limiter's per-user count and the upload size check. The
    web app's sign-out (POST /auth/sign-out), and the rate limiter's count of it by session, read
    with verify_access_token_for_sign_out instead.

    Args:
        token: JWT token string

    Returns:
        Decoded token data if valid, None otherwise. A token longer than MAX_ACCESS_TOKEN_LENGTH
        is None without being decoded, and so is one minted for another surface (its audience,
        app/core/surfaces.py: accepts_audience).
    """
    if isinstance(token, (str, bytes)) and len(token) > MAX_ACCESS_TOKEN_LENGTH:
        return None
    try:
        # A token must say when it ends: every token this server signs does (create_access_token), and one
        # without an end would be accepted for ever.
        payload = jwt.decode(
            token,
            _runtime_settings().jwt_secret_key,
            algorithms=[_runtime_settings().jwt_algorithm],
            options={"require": ["exp"], "verify_aud": False},   # the audience is checked below, by the surface
        )
    except (jwt.PyJWTError, RecursionError):
        # PyJWT before 2.14.0 let the RecursionError from a header nested deeper than the stack out
        # of jwt.decode. Such a token is invalid like any other, whatever the library does.
        return None
    from app.core import admin_run, surfaces
    if not surfaces.accepts_audience(surfaces.current_surface(), payload.get("aud")):
        return None
    # The administration on demand takes only its own run's tokens: one from an earlier run is refused there.
    if not admin_run.takes(payload):
        return None
    return payload


def verify_access_token_for_sign_out(token: str) -> Optional[dict]:
    """The claims of a token this server signed, whether or not it has expired; None otherwise.

    For the web app's sign-out (POST /auth/sign-out): the route reads with it to end the session
    a token names, and the rate limiter to count the sign-out by that session
    (app/core/rate_limiter.py: sign_out_session_of). A sign-out also follows a session that has run
    out, and ending the session then still matters: its row stays listed as signed in until it is
    ended. The signature, the algorithm and the length limit are checked exactly as
    verify_access_token checks them; the expiry and the surface the token was minted on are not
    (ending a session lets nobody in). only_ran_out asks it too, for what a refusal has the browser clear. Never use
    it to let a request in."""
    if isinstance(token, (str, bytes)) and len(token) > MAX_ACCESS_TOKEN_LENGTH:
        return None
    try:
        return jwt.decode(
            token,
            _runtime_settings().jwt_secret_key,
            algorithms=[_runtime_settings().jwt_algorithm],
            options={"verify_exp": False, "verify_aud": False, "require": ["exp"]},
        )
    except (jwt.PyJWTError, RecursionError):
        return None


def only_ran_out(token: Optional[str]) -> bool:
    """Whether a token that is refused (verify_access_token) was a session of this vault and is refused for nothing but
    its time: signed here, for this surface and this run, naming an account and a session, and past its end. Reads no
    database, so it says nothing of whether the account still stands. For what the refusal asks the browser to clear
    (app/core/site_data.py), never to let a request in."""
    claims = verify_access_token_for_sign_out(token) if token else None
    if not claims or not claims.get("sub") or not claims.get("session_token"):
        return False
    from app.core import admin_run, surfaces
    return (claims["exp"] <= datetime.now(timezone.utc).timestamp()
            and surfaces.accepts_audience(surfaces.current_surface(), claims.get("aud")) and admin_run.takes(claims))


# Session Token Generation
def generate_session_token() -> str:
    """
    Generate a secure session token.
    
    Returns:
        URL-safe session token string
    """
    return secrets.token_urlsafe(32)


# Secure Random String Generation
def generate_secure_random_string(length: int = 32) -> str:
    """
    Generate a cryptographically secure random string.

    Args:
        length: Length of the string in bytes (default 32)

    Returns:
        URL-safe random string
    """
    return secrets.token_urlsafe(length)


# Device sync secret — the opaque bearer credential a registered device presents to mint
# single-use SFTP sync credentials.
#
# Deliberately NOT a JWT: because verify_access_token() (jwt.decode) raises on it, every
# get_current_user route rejects it with 401 by construction, so only the device routes (guarded
# by their own dependency) can accept it. It is 256 bits from a CSPRNG (`secrets`, never the
# `random` module), shown to the client ONCE at register/rotate, and stored server-side ONLY as
# its sha256 (hash_device_secret). sha256 — not argon2 — is correct here: a 256-bit random has no
# low-entropy structure a slow KDF would protect, so a DB-hash leak yields nothing brute-forceable,
# and every mint/refresh avoids a needless KDF cost. The resolver confirms the hashed-value lookup
# with hmac.compare_digest (constant-time on the digest), so the final comparison leaks nothing;
# safety rests on the secret's 256-bit entropy, NOT on the indexed DB lookup being constant-time
# (it isn't, and need not be — a hit-vs-miss timing reveals only that a given hash is stored, which
# the holder of that token already knows).
def generate_device_secret() -> str:
    """A fresh opaque device sync secret: 32 CSPRNG bytes, URL-safe base64. Returned to the
    client exactly once; only its hash (hash_device_secret) is ever persisted."""
    return secrets.token_urlsafe(32)


def hash_device_secret(secret: str) -> str:
    """The at-rest form of a device sync secret: hex sha256 of the presented token. Only this is
    stored (devices.secret_hash / prev_secret_hash); the raw secret is never persisted. Callers
    confirm the hashed-value lookup with hmac.compare_digest (constant-time on the digest); the
    secret's 256-bit entropy — not the indexed DB lookup — is what makes the resolve safe."""
    return hashlib.sha256((secret or "").encode()).hexdigest()


# Input Sanitization
def sanitize_filename(filename: str) -> str:
    """
    Sanitize a filename to prevent path traversal attacks.
    
    Args:
        filename: Original filename
        
    Returns:
        Sanitized filename
    """
    # Remove any path separators and null bytes
    filename = filename.replace('/', '').replace('\\', '').replace('\0', '')

    # Strip ALL control characters (C0 incl. CR/LF, and DEL) so a stored name can't later
    # inject into a response header (Content-Disposition) or corrupt logs.
    filename = ''.join(c for c in filename if ord(c) >= 32 and ord(c) != 127)

    # Remove leading/trailing dots and spaces
    filename = filename.strip('. ')
    
    # Limit length
    if len(filename) > 255:
        # Preserve extension if present
        name, ext = filename.rsplit('.', 1) if '.' in filename else (filename, '')
        if ext:
            filename = name[:255-len(ext)-1] + '.' + ext
        else:
            filename = filename[:255]
    
    # Ensure filename is not empty
    if not filename:
        filename = f"file_{uuid.uuid4().hex[:8]}"
    
    return filename


def sanitize_path_component(component: str) -> str:
    """
    Sanitize a path component (folder/vault name).
    
    Args:
        component: Original path component
        
    Returns:
        Sanitized path component
    """
    return sanitize_filename(component)
