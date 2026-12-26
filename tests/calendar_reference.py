"""The calendar's encrypted texts, written a second time from ``docs/design/vault-calendar-encryption-v1.md``.

A test-only reference. It imports nothing of the application, and holds the page's code (static/js/calendar_text.js) and
the server's (app/core/calendar_format.py) to the document through the vectors ``tests/fixtures/crypto/tools/
gen_calendar.py`` makes with it.

- ``make_block`` and ``read_block``: section 3, the bytes that are sealed. A reader's two refusals are ``Unsupported``
  and ``Damaged``.
- ``seal_text`` and ``open_text``: section 2, over the content format's own reference (crypto_reference_vectors.py).
- ``seal_wrap`` and ``open_wrap``: section 4, the P-384 wrap of version 4.
- ``seal_copy`` and ``open_copy``: section 4, the server's own copy of a key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import crypto_reference_vectors as vectors
import hybrid_wrap_v3_reference as v3

FIXED = 32
WORDS_AT = 45
LAST_MOMENT = 8_640_000_000_000_000
LAST_SECOND = 7_258_118_400              # of an event's times: 2200-01-01T00:00Z
LARGEST_NUMBER = 2 ** 53 - 1
DEEPEST = 8
KIB = 1024


class Unsupported(ValueError):
    """A later version wrote it."""


class Damaged(ValueError):
    """It is damaged, or was changed."""


# --------------------------------------------------------------------------- what the words may be

UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ICON = re.compile(r"[a-z-]{1,20}")
HASH = re.compile(r"[0-9a-f]{96}")
BESIDE = re.compile(r"[a-z]{1,20}")
DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
CLOCK = re.compile(r"([01][0-9]|2[0-3]):[0-5][0-9]")


def is_text(value) -> bool:
    return isinstance(value, str)


def matches(pattern):
    return lambda value: is_text(value) and pattern.fullmatch(value) is not None


def whole(least, most=LARGEST_NUMBER):
    return lambda value: type(value) is int and least <= value <= most


def one_of(*values):
    return lambda value: any(type(value) is type(v) and value == v for v in values)


def flag(value) -> bool:
    return isinstance(value, bool)


def rising(values) -> bool:
    values = list(values)
    return all(a < b for a, b in zip(values, values[1:]))


def list_of(test, least=0):
    return lambda value: isinstance(value, list) and len(value) >= least and all(test(v) for v in value)


def is_moment(value) -> bool:
    return whole(0, LAST_SECOND)(value)


def is_span(value) -> bool:
    return isinstance(value, list) and len(value) == 2 and all(map(is_moment, value)) and value[0] <= value[1]


def is_time(value) -> bool:
    return isinstance(value, list) and len(value) == 3 and is_span(value[:2]) and whole(0, 2)(value[2])


def is_beside(value) -> bool:
    return (isinstance(value, list) and all(isinstance(one, list) and len(one) == 2 and matches(BESIDE)(one[0])
                                            and matches(HASH)(one[1]) for one in value)
            and rising(one[0] for one in value))


def is_month(value) -> bool:
    return whole(190001, 219912)(value) and 1 <= value % 100 <= 12


def is_months(value) -> bool:
    return isinstance(value, list) and len(value) == 2 and all(map(is_month, value)) and value[0] <= value[1]


def is_along(value) -> bool:
    return list_of(whole(1), 2)(value) and len(value) == 2 and value[0] <= value[1]


RULE_NAMES = {"day": [[]], "week": [["days"], ["days", "weekStart"]], "month": [["on"], ["nth", "weekday"]],
              "year": [["month", "on"], ["month", "nth", "weekday"]]}
RULE_TESTS = {"every": is_text, "step": whole(1), "days": list_of(whole(1, 7), 1), "weekStart": whole(1, 7),
              "on": whole(1, 31), "nth": one_of(-1, 1, 2, 3, 4), "weekday": whole(1, 7), "month": whole(1, 12),
              "until": matches(DAY), "count": whole(1), "goesOn": one_of(True)}
ENTRY_TESTS = {"day": matches(DAY), "clock": matches(CLOCK), "minutes": whole(0), "zone": is_text, "days": whole(1),
               "allDay": one_of(True), "rule": lambda value: is_rule(value), "without": list_of(matches(DAY), 1)}


def is_rule(value) -> bool:
    if not isinstance(value, dict) or not is_text(value.get("every")) or value["every"] not in RULE_NAMES:
        return False
    orders = [["every", "step", *middle, *end] for middle in RULE_NAMES[value["every"]]
              for end in (["until"], ["until", "goesOn"], ["count"])]
    return list(value) in orders and all(RULE_TESTS[name](v) for name, v in value.items())


def is_entry(value) -> bool:
    if not isinstance(value, dict):
        return False
    orders = [["day", *length, *rule, *without] for length in (["clock", "minutes", "zone"], ["days", "allDay"])
              for rule in ([], ["rule"]) for without in ([], ["without"])]
    return list(value) in orders and all(ENTRY_TESTS[name](v) for name, v in value.items())


def is_event(words) -> bool:
    if not (all(is_text(words[name]) for name in ("title", "text", "place"))
            and (words["icon"] == "" or matches(ICON)(words["icon"]))
            and list_of(is_entry, 1)(words["when"])
            and list_of(is_time, 1)(words["times"]) and rising(time[0] for time in words["times"])
            and (words["months"] is None or is_months(words["months"]))
            and all(flag(words[name]) for name in ("all_day", "people_visible", "may_propose"))
            and words["state"] in ("planned", "vote", "cancelled")
            and (words["vote_ends"] is None or is_moment(words["vote_ends"]))
            and (words["people"] is None or (list_of(matches(UUID), 1)(words["people"]) and rising(words["people"])))
            and (words["series"] is None or matches(UUID)(words["series"]))
            and (words["replaces"] is None or is_moment(words["replaces"]))
            and whole(1)(words["asked"]) and (words["along"] is None or is_along(words["along"]))
            and is_beside(words["beside"])):
        return False
    what = {time[2] for time in words["times"]}
    vote = words["state"] == "vote"
    return all((
        (words["people"] is not None) == words["people_visible"],
        (words["series"] is None) == (words["replaces"] is None),
        words["series"] is not None or words["along"] is None,
        all(("allDay" in entry) == words["all_day"] for entry in words["when"]),
        not words["all_day"] or all(start % 86400 == end % 86400 == 0 and start < end
                                    for start, end, _what in words["times"]),
        words["state"] != "planned" or len(words["when"]) == 1,
        not vote or (len(words["when"]) == len(words["times"]) and what == {0} and words["months"] is None
                     and not any("rule" in entry for entry in words["when"])),
        vote or words["vote_ends"] is None,
        words["months"] is None or 2 not in what))


def is_note(words) -> bool:
    return (words["answer"] in ("yes", "no", "maybe") and whole(-1, LAST_SECOND)(words["time"])
            and whole(1)(words["revision"]) and is_span(words["to"]) and is_text(words["text"])
            and (words["proposes"] is None or is_span(words["proposes"])))


def is_own(words) -> bool:
    kinds, of = words["kinds"], words["of"]
    if not (isinstance(kinds, list) and isinstance(of, dict)
            and all(isinstance(kind, dict) and list(kind) == ["id", "name", "colour"]
                    and all(is_text(v) for v in kind.values()) for kind in kinds)):
        return False
    ids = [kind["id"] for kind in kinds]
    return (len(set(ids)) == len(ids) and rising(of)
            and all(is_text(kind) and kind in ids for kind in of.values()))


def is_list(words) -> bool:
    people = words["people"]
    return (whole(1)(words["revision"]) and matches(HASH)(words["text"]) and isinstance(people, list) and bool(people)
            and all(isinstance(one, list) and len(one) == 2 and matches(UUID)(one[0])
                    and (one[1] is None or matches(HASH)(one[1])) for one in people)
            and rising(one[0] for one in people))


def later_word(kind: str, words: dict) -> bool:
    """Section 3.5, step 7."""
    if kind == "note":
        return is_text(words["answer"]) and words["answer"] not in ("yes", "no", "maybe")
    if kind != "event":
        return False
    if is_text(words["state"]) and words["state"] not in ("planned", "vote", "cancelled"):
        return True
    for entry in words["when"] if isinstance(words["when"], list) else ():
        if not isinstance(entry, dict):
            continue
        rule = entry.get("rule")
        if set(entry) - set(ENTRY_TESTS) or (isinstance(rule, dict) and (
                set(rule) - set(RULE_TESTS) or (is_text(rule.get("every")) and rule["every"] not in RULE_NAMES)
                or rule.get("goesOn", True) is not True)):
            return True
    return False


@dataclass(frozen=True)
class Text:
    magic: bytes
    most: int
    copies: tuple
    fields: tuple
    test: object


TEXTS = {
    "event": Text(b"DVC1", 40 * KIB, (0, 1), (
        "title", "text", "place", "icon", "when", "times", "months", "all_day", "people_visible", "may_propose",
        "state", "vote_ends", "people", "series", "replaces", "asked", "along", "beside"), is_event),
    "note": Text(b"DVA1", 4 * KIB, (0, 1), ("answer", "time", "revision", "to", "text", "proposes"), is_note),
    "own": Text(b"DVB1", 512 * KIB, (0,), ("kinds", "of"), is_own),
    "list": Text(b"DVR1", 40 * KIB, (0,), ("revision", "text", "people"), is_list),
}


# --------------------------------------------------------------------------- the block

def spell(words) -> bytes:
    return json.dumps(words, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def smallest(length: int) -> int:
    return next((size for size in (512, 1024, 2048) if length <= size), -(-length // 4096) * 4096)


def is_a_size(size: int) -> bool:
    return size in (512, 1024, 2048) or (size > 0 and size % 4096 == 0)


def make_block(kind: str, raw: bytes, *, copies: int, saved_at: int, size: int | None = None, length: int | None = None,
               after: bytes = b"", first: bytes | None = None) -> bytes:
    """The block with the words ``raw``. The later arguments make what no writer makes, for the refusals."""
    head = TEXTS[kind].magic + bytes(28) if first is None else first
    out = head + struct.pack(">BQI", copies, saved_at, len(raw) if length is None else length) + raw + after
    return out.ljust(smallest(len(out)) if size is None else size, b"\0")


def depth(raw: bytes) -> int:
    level = deepest = 0
    quoted = escaped = False
    for byte in raw:
        sign = chr(byte)
        if escaped:
            escaped = False
        elif quoted:
            escaped, quoted = sign == "\\", sign != '"'
        elif sign == '"':
            quoted = True
        elif sign in "[{":
            level += 1
            deepest = max(deepest, level)
        elif sign in "]}":
            level -= 1
    return deepest


def _refuse_number(_text):
    raise ValueError("not a whole number")


def _well_named(value, *, ids_in=None) -> bool:
    if isinstance(value, dict):
        named = matches(UUID) if value is ids_in else re.compile("[A-Za-z]").match
        return all(named(name) and _well_named(v, ids_in=ids_in)
                   for name, v in value.items())
    if isinstance(value, list):
        return all(_well_named(v, ids_in=ids_in) for v in value)
    return type(value) is not int or abs(value) <= LARGEST_NUMBER


def read_block(kind: str, block: bytes) -> dict:
    """Section 3.5, in its order. The words with the two values beside them."""
    text = TEXTS[kind]
    if block[:3] == text.magic[:3] and len(block) > 3 and block[3] != text.magic[3]:
        raise Unsupported("a later layout")
    if not is_a_size(len(block)) or block[:FIXED] != text.magic + bytes(28):
        raise Damaged("not a text of this kind")
    if len(block) > text.most:
        raise Unsupported("larger than a writer may take")
    copies, saved_at, length = struct.unpack(">BQI", block[FIXED:WORDS_AT])
    if copies not in text.copies:
        raise Unsupported("copies")
    if saved_at > LAST_MOMENT or WORDS_AT + length > len(block) or any(block[WORDS_AT + length:]):
        raise Damaged("a time, a length or what comes after the words")
    raw = block[WORDS_AT:WORDS_AT + length]
    if depth(raw) > DEEPEST:
        raise Damaged("too deep")
    try:
        words = json.loads(raw.decode("utf-8"), parse_float=_refuse_number, parse_constant=_refuse_number)
        same = spell(words) == raw
    except ValueError:
        raise Damaged("no JSON") from None
    if not same or not isinstance(words, dict) or not _well_named(
            words, ids_in=words.get("of") if kind == "own" else None):
        raise Damaged("not the one spelling")
    if set(words) > set(text.fields):
        raise Unsupported("a field more")
    if tuple(words) != text.fields:
        raise Damaged("the fields")
    if later_word(kind, words):
        raise Unsupported("a word")
    if not text.test(words):
        raise Damaged("a field")
    return {"words": words, "copies": copies, "saved_at": saved_at}


# --------------------------------------------------------------------------- the sealed text

def seal_text(key: bytes, block: bytes, vault: str, thing: str, number: int, *, blob_id: bytes, nonce: bytes) -> bytes:
    return vectors.encode_zk_content_v2({"inputs": {
        "dek_hex": key.hex(), "blob_id_hex": blob_id.hex(), "chunk_size": 1_048_576, "vault_id": vault,
        "object_id": thing, "dek_epoch": number, "plaintext_b64": vectors.b64e(block), "nonces_hex": [nonce.hex()]}})


def grown_text(key: bytes, block: bytes, vault: str, thing: str, number: int, *, blob_id: str, nonces: list,
               first: str = "", flip: int = -1, chunks: tuple = (0, 1), empty: bool = False) -> bytes:
    """The sealed text of ``block`` with zeros after it up to 1 MiB and 4 KiB: two chunks, more than a writer takes.
    ``first``: other first 32 bytes; ``flip``: where one bit of the text is another; ``chunks``: which are there, in
    their order; ``empty``: the block ends with the first chunk, and an empty one comes after it."""
    chunk = 1_048_576
    block = (bytes.fromhex(first) + block[len(first) // 2:]).ljust(chunk if empty else chunk + 4096, b"\0")
    if empty:                                           # the content format's own writer makes no such text
        head = vectors.V2_MAGIC + bytes([2, 4, 0, 0]) + struct.pack(">I", chunk) + bytes.fromhex(blob_id)
        place = vectors._v2_content_context(vault, thing, number)
        cipher = AESGCM(vectors._hkdf(key, salt=vectors.V2_SALT, info=(
            vectors.V2_INFO_CONTENT + b"\0" + place + b"\0" + bytes.fromhex(blob_id))))
        parts = [bytes.fromhex(nonce) + cipher.encrypt(bytes.fromhex(nonce), part, vectors._v2_content_aad(
            head, place, i, i == 1, 2, chunk)) for i, (nonce, part) in enumerate(zip(nonces, (block, b"")))]
        return head + b"".join(parts)
    text = vectors.encode_zk_content_v2({"inputs": {
        "dek_hex": key.hex(), "blob_id_hex": blob_id, "chunk_size": chunk, "vault_id": vault, "object_id": thing,
        "dek_epoch": number, "plaintext_b64": vectors.b64e(block), "nonces_hex": nonces}})
    if flip >= 0:
        text = text[:flip] + bytes([text[flip] ^ 1]) + text[flip + 1:]
    ends = 28, 28 + 12 + chunk + 16, len(text)
    return text[:28] + b"".join(text[ends[i]:ends[i + 1]] for i in chunks)


CONTENT = b"DVZ2" + bytes([2, 4, 0, 0]) + struct.pack(">I", 1_048_576)


def open_text(key: bytes, sealed: bytes, vault: str, thing: str, number: int) -> bytes:
    if sealed[:4] == b"DVZ2" and sealed[4:5] > b"\2":
        raise Unsupported("a later content format")
    if sealed[:12] != CONTENT:
        raise Damaged("not a sealed text of a calendar")
    try:
        return vectors.decode_zk_content_v2(sealed, dek_hex=key.hex(), vault_id=vault, object_id=thing,
                                            dek_epoch=number)
    except (InvalidTag, ValueError):
        raise Damaged("it does not open") from None


# --------------------------------------------------------------------------- the wraps

@dataclass(frozen=True)
class Wrap:
    purpose: int
    suite: int
    name: str
    label: bytes


WRAPS = {
    "wrap-event": Wrap(0x0A, 0x0281, "dv-wrap-event-p384-gcm-v4", b"dockvault-zk-event-key-v4"),
    "wrap-answer": Wrap(0x0B, 0x0291, "dv-wrap-answer-p384-gcm-v4", b"dockvault-zk-answer-key-v4"),
    "wrap-book": Wrap(0x0C, 0x02A1, "dv-wrap-book-p384-gcm-v4", b"dockvault-zk-book-key-v4"),
    "wrap-roster": Wrap(0x11, 0x02B1, "dv-wrap-roster-p384-gcm-v4", b"dockvault-zk-roster-key-v4"),
}
SALT = b"dockvault-zk-envelope-v2-salt-01"


# Every number the registry has in use for something, a wrap or not. One that is only reserved says nothing yet.
IN_USE = {int(suite["id"], 16) for suite in json.loads((Path(__file__).resolve().parents[1] / "docs" /
          "crypto-suites.json").read_text(encoding="utf-8"))["suites"] if suite["status"] != "reserved"}


def header(kind: str) -> bytes:
    return b"DVZ2\x04" + struct.pack(">BH", WRAPS[kind].purpose, WRAPS[kind].suite)


def context(subject: str, recipient: str, number: int) -> bytes:
    if type(number) is not int or not 1 <= number <= 2 ** 31 - 1:
        raise ValueError("a number is from 1 to 2,147,483,647")
    return v3.uuid_text(subject) + b"\0" + v3.uuid_text(recipient) + b"\0" + struct.pack(">I", number)


def public_point(scalar: bytes) -> bytes:
    return v3.p384_point(v3.p384_private(scalar).public_key())


def _agree(scalar: bytes, point: bytes) -> bytes:
    try:
        return v3.p384_private(scalar).exchange(ec.ECDH(), v3.check_point(point))
    except ValueError:
        raise Damaged("no point of the curve in its one spelling") from None


def _derived(kind, bound, point, recipient, sender, sealed, z, s) -> tuple:
    info = WRAPS[kind].label + b"\0" + bound + point + recipient + sender + hashlib.sha384(sealed).digest()
    return info, v3.hkdf_expand(v3.hkdf_extract(SALT, z + s), info, 32)


def seal_wrap(kind: str, key: bytes, sealed: bytes, *, subject: str, recipient_id: str, number: int, sender: bytes,
              recipient: bytes, one_time: bytes, nonce: bytes) -> dict:
    """The wrap of ``key`` by the holder of the private key ``sender`` for the public key ``recipient``, and what it is
    worked out from."""
    head, bound, point = header(kind), context(subject, recipient_id, number), public_point(one_time)
    z, s = _agree(one_time, recipient), _agree(sender, recipient)
    info, wrap_key = _derived(kind, bound, point, recipient, public_point(sender), sealed, z, s)
    return {"header": head, "context": bound, "one_time_point": point, "z": z, "s": s, "info": info,
            "wrap_key": wrap_key, "wrap": head + point + nonce + AESGCM(wrap_key).encrypt(nonce, key, head + bound)}


def open_wrap(kind: str, wrap: str, sealed: bytes, *, subject: str, recipient_id: str, number: int, own: bytes,
              sender: bytes) -> bytes:
    """The key, for the holder of the private key ``own``, from the holder of the public key ``sender``. Section 4,
    "The order": a wrap of a later page is one of a later version, or of a suite that nothing of today has."""
    if len(wrap) < 11:
        raise Damaged("of no version")
    try:
        head = base64.b64decode(wrap[:11] + "=", validate=True)
    except ValueError:
        raise Damaged("no wrap") from None
    if head[:4] != b"DVZ2" or head[4] < 4:
        raise Damaged("no wrap of version 4")
    if head[4] > 4:
        raise Unsupported("a wrap of a later version")
    suite = int.from_bytes(head[6:8], "big")
    others = (IN_USE | {one.suite for one in WRAPS.values()}) - {WRAPS[kind].suite}
    if head[5] != WRAPS[kind].purpose or suite in others:
        raise Damaged("a wrap for something else")
    if suite != WRAPS[kind].suite:
        raise Unsupported("a suite of a later page")
    try:
        raw = base64.b64decode(wrap, validate=True)
    except ValueError:
        raise Damaged("not base64") from None
    if vectors.b64e(raw) != wrap or len(raw) != 165:
        raise Damaged("not a wrap of this kind")
    point, nonce, body = raw[8:105], raw[105:117], raw[117:]
    bound = context(subject, recipient_id, number)
    _info, wrap_key = _derived(kind, bound, point, public_point(own), sender, sealed, _agree(own, point),
                               _agree(own, sender))
    try:
        return AESGCM(wrap_key).decrypt(nonce, body, raw[:8] + bound)
    except InvalidTag:
        raise Damaged("it does not open") from None


# --------------------------------------------------------------------------- the server's copy of a key

def _copy_key(deployment: bytes, item: str) -> bytes:
    def derive(ikm, salt, info):
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)
    root = derive(deployment, b"dockvault-item-key-enc-key-v1", b"item-key")
    return derive(root, b"dockvault-item-key-obj-v1", bytes.fromhex(item.replace("-", "")))


def _copy_bound(kind: str, item: str, number: int, sealed: bytes) -> bytes:
    return (f"dockvault-item-key:{kind}:server:".encode() + bytes.fromhex(item.replace("-", ""))
            + struct.pack(">Q", number) + hashlib.sha384(sealed).digest())


def seal_copy(deployment: bytes, key: bytes, sealed: bytes, *, kind: str, item: str, number: int, nonce: bytes) -> str:
    """The server's own copy of the ``key`` of a ``sealed`` text, under the ``deployment`` key."""
    body = AESGCM(_copy_key(deployment, item)).encrypt(nonce, key, _copy_bound(kind, item, number, sealed))
    return "ikey1:" + vectors.b64e(nonce + body)


def open_copy(deployment: bytes, copy: str, sealed: bytes, *, kind: str, item: str, number: int) -> bytes:
    if not copy.startswith("ikey1:"):
        raise Unsupported("another marker")
    raw = base64.b64decode(copy[6:], validate=True)
    return AESGCM(_copy_key(deployment, item)).decrypt(raw[:12], raw[12:], _copy_bound(kind, item, number, sealed))
