"""Decoy values that no response of the vault ever holds, and the search of a response for them.

A decoy is a value put where no code path reads it for a response: a variable in .env that nothing reads, a row of a
table that nothing queries, a file that nothing opens. A response that holds one shows that something read what it
should not have and printed it. Each decoy has an id (a short lower-case name, the only thing a detection records of
it) and an epoch, a number that a rotation raises. Its value, the token, is never stored here: it is derived again
whenever it is needed, from the key every deployment already keeps (ENCRYPTION_KEY). So there is no new secret to back
up and nothing to restore, and a restore on another host derives the same values.

    the decoy key   HKDF-SHA256 of ENCRYPTION_KEY (its UTF-8 bytes, as the vault's other keys derived from it take
                    it), with no salt and the info KEY_INFO, 32 bytes
    a token         the first 16 bytes of HMAC-SHA256(the decoy key, TOKEN_PREFIX + id + "/" + epoch), written as 32
                    lower-case hex digits; an id holds no "/", so no two pairs of an id and an epoch read the same

The repository is public, so a fixed token would be known to everyone; derived from the deployment's own key, each
deployment's tokens are its own. With 128 bits a chance match is about 2^-128 at each position read, so no list of
harmless matches is needed. The tokens share no visible prefix: ordinary text that began the same way would match,
and anyone who reads this file would learn what to strip.

A token is looked for as it is written, and as it reads in the usual encodings of the bytes that hold it (ENCODINGS).
Each needle is the part of its encoding that does not depend on the bytes around the token, so where the token sits
in what was encoded does not matter:

    raw             the token
    upper           the token in upper case
    base64-N        base64 of the token's bytes from the N-th on (N from 0 to 2), whole groups of three only: one
                    needle for each place a token can start in a group of three bytes. A token holds hex digits only,
                    whose base64 holds no "+" and no "/", so each needle is also the URL-safe base64.
    hex             the hex of the token's bytes, which holds decimal digits only, so its upper case is the same
    base32-N        base32 of the token's bytes from the N-th on (N from 0 to 4), whole groups of five only
    json-escape     the token's first JSON_ESCAPED characters, each written as a JSON escape (a backslash, "u00" and
                    its two hex digits), as a JSON string may write any character; those digits are decimal ones too

Percent-encoding leaves letters and digits as they are, so its needle is the raw one. An encoding chosen to hide the
token (a cipher, compression, a value cut into parts) is not found: this is a tripwire for the common, clumsy case.

``Matcher`` looks for every needle of a set of tokens with bytes.find, which was measured about ten times faster than
a regular expression; a faster matcher may take its place if it answers the same. ``scan(chunk, tail)`` reads one
piece of a body, and ``tail`` is the end of what came before it (``carry`` keeps it: the longest needle's length less
one, the matcher's ``tail_length``), so a token cut between two pieces is found once, in the piece where it ends. A
hit names the decoy, the epoch and the encoding, never the token.

A rotation starts a new epoch. The epochs before it stay armed for GRACE_SECONDS after the rotation that retired
them (``armed_epochs``), because a value taken before a rotation is still a signal.

Nothing here writes to a log or to the error output, and no value of this module carries a token in its repr or in an
error's message. The log, the Activity page and the audit export are themselves responses: a token written there
would be found in them, and would tell anyone who can read them the value.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import time
from typing import Callable, Iterable, Mapping, NamedTuple, Optional, Tuple

# The derivation. Changing either string changes every token, and a decoy put in place before would no longer match.
KEY_INFO = b"dockvault/canary-key/v1"
TOKEN_PREFIX = b"dockvault/canary/v1/"
KEY_BYTES = 32
TOKEN_BYTES = 16

# How many of a token's first characters the json-escape needle writes: 64 bits of it, in 96 bytes.
JSON_ESCAPED = 16

# The highest epoch a decoy can have.
MAX_EPOCH = 10 ** 9

# How long an epoch stays armed after the rotation that retired it, in seconds: 90 days.
GRACE_SECONDS = 90 * 24 * 3600


class DecoyKeyUnavailable(RuntimeError):
    """No key to derive the decoys from (ENCRYPTION_KEY is empty), so no decoy can be derived or found."""


class Hit(NamedTuple):
    decoy_id: str
    epoch: int
    encoding: str      # the name of the needle's encoding (ENCODINGS)


class Needle(NamedTuple):
    value: bytes
    hit: Hit           # what finding it means

    def __repr__(self) -> str:
        # Never the value: a needle printed into a log would be found in it.
        return (f"Needle({self.hit.decoy_id!r}, epoch {self.hit.epoch}, {self.hit.encoding}, "
                f"{len(self.value)} bytes)")


def _whole_groups(encode: Callable[[bytes], bytes], group: int, skip: int) -> Callable[[bytes], bytes]:
    """The encoding of the token's bytes from the ``skip``-th on, cut to whole groups of ``group`` bytes: what an
    encoding of any bytes that hold the token, at a place where a group starts ``skip`` bytes into it, holds whatever
    surrounds it."""
    def encoded(token: bytes) -> bytes:
        rest = token[skip:]
        return encode(rest[:len(rest) // group * group])
    return encoded


def _json_escaped(token: bytes) -> bytes:
    return "".join("\\u%04x" % c for c in token[:JSON_ESCAPED]).encode("ascii")


# Each encoding a token is looked for in: its name, and the needle it makes of the token's bytes.
ENCODINGS: Tuple[Tuple[str, Callable[[bytes], bytes]], ...] = (
    ("raw", bytes),
    ("upper", bytes.upper),
    *((f"base64-{n}", _whole_groups(base64.b64encode, 3, n)) for n in range(3)),
    ("hex", lambda token: token.hex().encode("ascii")),
    *((f"base32-{n}", _whole_groups(base64.b32encode, 5, n)) for n in range(5)),
    ("json-escape", _json_escaped),
)


def _check_id(decoy_id) -> str:
    """The id, when a detection can record it whole (the evidence field decoy_id of app/core/tripwire.py)."""
    from app.core import tripwire
    try:
        kept = tripwire.FIELDS["decoy_id"](decoy_id)
    except Exception:  # noqa: BLE001 - the field's check refuses by raising
        kept = None
    if not isinstance(decoy_id, str) or kept != decoy_id:
        raise ValueError("a decoy's id is a short lower-case name that a detection can record")
    return decoy_id


def _check_epoch(epoch) -> int:
    if not isinstance(epoch, int) or isinstance(epoch, bool) or not 1 <= epoch <= MAX_EPOCH:
        raise ValueError(f"a decoy's epoch is a whole number from 1 to {MAX_EPOCH}")
    return epoch


def decoy_key(secret: Optional[str] = None) -> bytes:
    """The key every token is derived from: HKDF-SHA256 of ``secret``, by default the deployment's ENCRYPTION_KEY.
    Raises DecoyKeyUnavailable when there is none."""
    if secret is None:
        from app.core.config import settings
        secret = getattr(settings, "encryption_key", "") or ""
    if not isinstance(secret, str) or not secret.strip():
        raise DecoyKeyUnavailable("no ENCRYPTION_KEY to derive the decoys from")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=None, info=KEY_INFO).derive(secret.encode("utf-8"))


def token(decoy_id: str, epoch: int, key: bytes) -> str:
    """The value of the decoy ``decoy_id`` in ``epoch``, under ``key`` (decoy_key): 32 lower-case hex digits."""
    _check_id(decoy_id)
    _check_epoch(epoch)
    if not isinstance(key, bytes) or len(key) != KEY_BYTES:
        raise ValueError(f"a decoy key is {KEY_BYTES} bytes")
    message = TOKEN_PREFIX + f"{decoy_id}/{epoch}".encode("ascii")
    return hmac.new(key, message, hashlib.sha256).digest()[:TOKEN_BYTES].hex()


def needles(decoy_id: str, epoch: int, key: bytes) -> Tuple[Needle, ...]:
    """The needles of the decoy ``decoy_id`` in ``epoch``: one for each encoding, the same bytes once, under the
    first encoding that makes them."""
    value = token(decoy_id, epoch, key).encode("ascii")
    made = {}
    for name, encode in ENCODINGS:
        made.setdefault(encode(value), Hit(decoy_id, epoch, name))
    return tuple(Needle(needle, hit) for needle, hit in made.items())


def armed_epochs(current: int, retired: Optional[Mapping[int, float]] = None, *, now: Optional[float] = None,
                 grace_seconds: float = GRACE_SECONDS) -> Tuple[int, ...]:
    """The epochs whose tokens are looked for, newest first: ``current``, and each earlier epoch of ``retired``
    (epoch -> when a rotation retired it, in seconds as time.time() gives them) retired less than ``grace_seconds``
    before ``now``. An entry that is no earlier epoch, or whose time is no number, is passed over."""
    _check_epoch(current)
    now = time.time() if now is None else now
    armed = {current}
    for epoch, retired_at in dict(retired or {}).items():
        if (isinstance(epoch, int) and not isinstance(epoch, bool) and 1 <= epoch < current
                and isinstance(retired_at, (int, float)) and not isinstance(retired_at, bool)
                and now - retired_at < grace_seconds):
            armed.add(epoch)
    return tuple(sorted(armed, reverse=True))


def _as_bytes(data) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError("a matcher reads bytes")


class Matcher:
    """Finds the needles of a set of tokens in a body read in pieces, with bytes.find."""

    def __init__(self, found: Iterable[Needle]):
        unique = {}
        for needle in found:
            if not isinstance(needle, Needle) or not needle.value:
                raise TypeError("a matcher is made of needles")
            unique.setdefault(needle.value, needle)
        self._needles: Tuple[Needle, ...] = tuple(unique.values())
        # Kept from one piece to the next: a needle cut between two pieces has at most this much in the first.
        self.tail_length = max((len(n.value) for n in self._needles), default=1) - 1

    def __len__(self) -> int:
        return len(self._needles)

    def __repr__(self) -> str:
        return f"Matcher({len(self._needles)} needles, tail {self.tail_length})"

    def scan(self, chunk, tail=b"") -> Optional[Hit]:
        """The hit of a needle that ends in ``chunk``, read after ``tail`` (what ``carry`` kept of the pieces before
        it), or None. A needle wholly in ``tail`` was found when its own piece was read, and is not found again."""
        if not isinstance(chunk, bytearray):        # which is searched as it is
            chunk = _as_bytes(chunk)
        tail = _as_bytes(tail)[-self.tail_length:] if self.tail_length else b""
        if tail:
            joined = tail + chunk[:self.tail_length]
            cut = len(tail)
            for needle in self._needles:
                at = joined.find(needle.value, max(0, cut - len(needle.value) + 1))
                if 0 <= at < cut:
                    return needle.hit
        for needle in self._needles:
            if chunk.find(needle.value) >= 0:
                return needle.hit
        return None

    def carry(self, chunk, tail=b"") -> bytes:
        """What to read the next piece after, once ``chunk`` was read after ``tail``: their last tail_length bytes."""
        if not self.tail_length:
            return b""
        if len(chunk) >= self.tail_length:
            return bytes(chunk[-self.tail_length:])
        return (_as_bytes(tail) + _as_bytes(chunk))[-self.tail_length:]


def matcher(decoy_ids: Iterable[str], current_epoch: int, retired: Optional[Mapping[int, float]] = None, *,
            now: Optional[float] = None, grace_seconds: float = GRACE_SECONDS,
            secret: Optional[str] = None) -> Matcher:
    """A matcher for every needle of every decoy of ``decoy_ids`` in every armed epoch (armed_epochs), under the key
    of ``secret`` (decoy_key: by default ENCRYPTION_KEY)."""
    key = decoy_key(secret)
    epochs = armed_epochs(current_epoch, retired, now=now, grace_seconds=grace_seconds)
    return Matcher(n for decoy_id in decoy_ids for epoch in epochs for n in needles(decoy_id, epoch, key))
