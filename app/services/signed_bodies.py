"""The check of a signed body of an account statement (0x08), a wrap write (0x09) or an envelope retirement (0x0A),
key-proof design section 14: the server writes the body again and compares.

The bytes are parsed (a key twice is refused), every member's type and form is checked by its key, the keys must
stand in the one order the browser writes them in, and the value is serialized again as compact JSON with every
character above 0x7f escaped. Any difference from the bytes received is malformed: another key order, spaces, a
character escaped that need not be, a byte-order mark, an upper-case UUID or hex digit, 1.0 or true where a whole
number is due, base64 that is not canonical. The check comes before a challenge is looked up, so a malformed body
consumes nothing.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import uuid
from typing import Optional

# Every key a signed body may hold, in the one order the browser writes them in. No two keys stand in opposite orders
# in two bodies, so one order serves them all.
SIGNED_KEY_ORDER = ("statement", "component_ids", "encrypted_private_key", "replaces", "keeps", "retires",
                    "lost_vaults", "gives_up", "vault_id", "grant", "reporter_id", "components", "rows", "link_id",
                    "link_kind", "generation", "row_id", "kind", "epoch", "recipient_id", "epochs", "generations",
                    "component", "public_key", "blob", "wrap_sha256")
_UUID_KEYS = ("vault_id", "reporter_id", "row_id", "recipient_id", "link_id")
_UUID_LIST_KEYS = ("component_ids", "keeps", "retires")
# What a vault lost names beside its id: the epochs of a direct vault, the team generations of a hierarchical one.
LOST_NUMBER_KEYS = ("epochs", "generations")
_HEX_KEYS = ("wrap_sha256", "replaces")
_B64_KEYS = ("blob", "public_key")
_STRING_KEYS = ("statement", "link_kind", "kind", "encrypted_private_key")
_HEX_64 = re.compile(r"[0-9a-f]{64}")


def is_uuid(value) -> bool:
    """A UUID in its canonical form: 36 characters, lower case."""
    if not isinstance(value, str) or len(value) != 36:
        return False
    try:
        return str(uuid.UUID(value)) == value
    except ValueError:
        return False


def whole_number(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _canonical_b64(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    return base64.b64encode(raw).decode("ascii") == value


def _ascending(values: list) -> bool:
    return all(a < b for a, b in zip(values, values[1:]))


def lost_vaults_form(value) -> bool:
    """The one form of ``lost_vaults`` (key proof, 14.5): a list of objects, each with exactly two keys, ``vault_id``
    first, then ``epochs`` (a direct vault) or ``generations`` (a hierarchical one), never both and never neither;
    the numbers whole, ascending, none twice, never none; the vaults ascending by id, none twice. An empty list is
    the form of no vault lost; a list of bare vault ids is not this form."""
    if not isinstance(value, list):
        return False
    for entry in value:
        keys = list(entry) if isinstance(entry, dict) else []
        if len(keys) != 2 or keys[0] != "vault_id" or keys[1] not in LOST_NUMBER_KEYS or not is_uuid(entry[keys[0]]):
            return False
        numbers = entry[keys[1]]
        if not isinstance(numbers, list) or not numbers or not all(whole_number(n) for n in numbers) \
                or not _ascending(numbers):
            return False
    return _ascending([entry["vault_id"] for entry in value])


def _field_form(key: str, value) -> bool:
    if key in _UUID_KEYS:
        return is_uuid(value)
    if key in _UUID_LIST_KEYS:
        return isinstance(value, list) and all(is_uuid(v) for v in value)
    if key == "lost_vaults":
        return lost_vaults_form(value)
    if key == "replaces" and value is None:
        # Null, written out, names no stored envelope (key proof, 14.5).
        return True
    if key in _HEX_KEYS:
        return isinstance(value, str) and _HEX_64.fullmatch(value) is not None
    if key in _B64_KEYS:
        return _canonical_b64(value)
    if key in _STRING_KEYS:
        return isinstance(value, str)
    if key in ("epoch", "generation"):
        return whole_number(value)
    if key == "component":
        return whole_number(value) or is_uuid(value)
    if key == "epochs":
        return isinstance(value, list) and all(whole_number(v) for v in value)
    if key in ("rows", "components"):
        return isinstance(value, list) and all(isinstance(v, dict) and _signed_form(v) for v in value)
    if key == "grant":
        return isinstance(value, dict) and _signed_form(value)
    if key == "gives_up":
        return value is None or is_uuid(value)
    return False


def _signed_form(value: dict) -> bool:
    ranks = [SIGNED_KEY_ORDER.index(k) if k in SIGNED_KEY_ORDER else -1 for k in value]
    return -1 not in ranks and ranks == sorted(ranks) and all(_field_form(k, v) for k, v in value.items())


def _no_key_twice(items):
    keys = [k for k, _ in items]
    if len(keys) != len(set(keys)):
        raise ValueError("a key twice")
    return dict(items)


def compact(value) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def value_of(body: bytes) -> Optional[dict]:
    """The value of a signed body that passes the check, or None."""
    try:
        value = json.loads(body.decode("utf-8"), object_pairs_hook=_no_key_twice)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(value, dict) or not _signed_form(value) or compact(value) != body:
        return None
    return value
