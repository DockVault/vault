"""Opening a password-protected vault with its password once: two signed receipts in the password's place.

The web app used to keep a vault's password in the tab's store and send it with every request into the vault. Now it
gives the password once (POST /vaults/{id}/receipts) and gets two receipts for it, and forgets the password:

    the stored one   the only one that lies in the tab's store. It opens the vault again (it is given for new receipts)
                     and nothing else. Good for as long as the vault's password may be remembered, counted from when it
                     was given.
    the open one     in the page's memory only, sent with each request into the vault (X-Vault-Receipt). Good until
                     the latest end, and it gives no other receipt.

The latest end of both is worked out once, when the password is typed: twelve hours, or the time the password may be
remembered where that is longer. Every receipt given for a stored one carries it on as it was.

Nothing is stored. A receipt is its times and an HMAC-SHA-256 under a key derived from ENCRYPTION_KEY for this purpose
alone, over (each value tagged and length-prefixed, so no two lists give the same bytes): the kind, the sign-in (the
token's sign_in_id, which "Stay signed in" keeps and a sign-out ends), the vault, the account, when the password was
typed, when this receipt was given, its end, the latest end, and a mark of the vault's password as it was. The mark is
a keyed hash too, so it says nothing about the password; that it is beside the signature lets a refusal say that the
password was changed, which it does only for a receipt that was good. Any change of the vault's password (each writes a
new hash) voids every receipt for that vault at once.

What a receipt does not decide: whether the account may reach the vault is asked at each request before it
(app/services/vault_service.py get_vault), and which routes take one is said by each route: deleting the vault, changing
its password and whatever hands the access on ask for the password itself.
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from datetime import datetime, timezone
from typing import NamedTuple, Optional

from app.core.vault_unlock_receipts import _b64, _e_bytes, _e_text, _e_uuid, _unb64, credential_digest

STORED = "stored"
OPEN = "open"
KINDS = (STORED, OPEN)
PREFIX = "dvv1"
LONGEST = 12 * 3600                 # seconds from the typing to the latest end, unless remembering is longer
REMEMBERED_MINUTES = 15             # a vault that says nothing of its own (vaults.unlock_remember_minutes NULL)
CLOCKS = 60                         # seconds a receipt may seem to come from the future: clocks differ, and are set
MAX_CHARS = 512                     # longer than any receipt
CHANGED, LATEST_END, REMEMBERED = "password_changed", "latest_end", "remembered"        # why one is no good any more

_LABEL = b"dvvault-receipt-v1\x00"
_MARK_LABEL = b"dvvault-receipt-mark-v1\x00"
_HKDF_SALT = b"dockvault-vault-receipt-v1"
_HKDF_INFO = b"vault-receipt"
_TIMES = struct.Struct(">4q16s")    # typed, given, end, latest end (seconds since 1970), the mark


class Look(NamedTuple):
    """What a receipt is worth. ``reason``: why it is no good, only for one that was; ``hours``: from the typing to its
    latest end; ``typed`` and ``latest``: carried into the receipts given for it."""
    good: bool
    reason: Optional[str] = None
    hours: Optional[int] = None
    typed: int = 0
    latest: int = 0


class Given(NamedTuple):
    open: str
    stored: Optional[str]           # None where the password may not be remembered
    open_seconds: int
    stored_seconds: Optional[int]
    hours: int


def _key() -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from app.core.security import _runtime_settings
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=_HKDF_SALT, info=_HKDF_INFO).derive(
        _runtime_settings().encryption_key.encode())


def _mark(key: bytes, vault_id, password_hash: str) -> bytes:
    message = _MARK_LABEL + _e_uuid(vault_id) + _e_bytes(credential_digest(password_hash))
    return hmac.new(key, message, hashlib.sha256).digest()[:16]


def _mac(key: bytes, kind: str, sign_in: str, vault_id, user_id, times: bytes) -> bytes:
    message = (_LABEL + _e_text(kind) + _e_text(sign_in) + _e_uuid(vault_id) + _e_uuid(user_id) + _e_bytes(times))
    return hmac.new(key, message, hashlib.sha256).digest()


def _now(now: Optional[float]) -> int:
    return int(datetime.now(timezone.utc).timestamp() if now is None else now)


def _one(kind, *, sign_in, vault_id, user_id, password_hash, typed, given, end, latest) -> str:
    key = _key()
    times = _TIMES.pack(typed, given, end, latest, _mark(key, vault_id, password_hash))
    return f"{PREFIX}.{_b64(times)}.{_b64(_mac(key, kind, sign_in, vault_id, user_id, times))}"


def give(*, sign_in: str, vault_id, user_id, password_hash: str, remember_minutes: int, stands: Optional[Look] = None,
         now: Optional[float] = None) -> Given:
    """Both receipts: for the password, right this moment, or for a stored one that is good (``stands``, its Look).
    ``sign_in`` is required: a receipt is always a sign-in's. ``password_hash`` is the one the password, or the stored
    receipt, was checked against."""
    if not sign_in or not password_hash:
        raise ValueError("a receipt is bound to a sign-in and a vault's password, and one of them is not there")
    if stands is not None and not stands.good:
        raise ValueError("no receipt is given for one that is no good")
    # Never before the password was typed, also where the clock was put back a little since: it would be void at once.
    given = max(_now(now), stands.typed) if stands else _now(now)
    typed = stands.typed if stands else given
    latest = stands.latest if stands else given + max(LONGEST, remember_minutes * 60)
    of = dict(sign_in=sign_in, vault_id=vault_id, user_id=user_id, password_hash=password_hash, typed=typed,
              given=given, latest=latest)
    end = min(given + remember_minutes * 60, latest)
    return Given(open=_one(OPEN, end=latest, **of),
                 stored=_one(STORED, end=end, **of) if remember_minutes > 0 else None,
                 open_seconds=latest - given, stored_seconds=end - given if remember_minutes > 0 else None,
                 hours=round((latest - typed) / 3600))


def look(receipt, kind: str, *, sign_in: Optional[str], vault_id, user_id, password_hash: Optional[str],
         remember_minutes: Optional[int] = None, now: Optional[float] = None) -> Look:
    """What ``receipt`` is worth as one of ``kind`` for exactly these bindings, now. ``remember_minutes``: how long the
    vault's password may be remembered now, which a stored one must fit too. Never raises."""
    nothing = Look(False)
    try:
        if (kind not in KINDS or not sign_in or not password_hash or not isinstance(receipt, str)
                or len(receipt) > MAX_CHARS):
            return nothing
        prefix, times, mac = receipt.split(".")
        if prefix != PREFIX:
            return nothing
        key, times = _key(), _unb64(times)
        if not hmac.compare_digest(_unb64(mac), _mac(key, kind, str(sign_in), vault_id, user_id, times)):
            return nothing
        typed, given, end, latest, mark = _TIMES.unpack(times)
        at, hours = _now(now), round((latest - typed) / 3600)
        if not typed <= given <= at + CLOCKS:
            return nothing
        if not hmac.compare_digest(mark, _mark(key, vault_id, password_hash)):
            return Look(False, CHANGED, hours)
        if at >= latest:
            return Look(False, LATEST_END, hours)
        if at >= end or (kind == STORED and at >= given + (remember_minutes or 0) * 60):
            return Look(False, REMEMBERED, hours)
        return Look(True, None, hours, typed, latest)
    except Exception:  # noqa: BLE001 -- anything malformed is simply not a receipt
        return nothing

