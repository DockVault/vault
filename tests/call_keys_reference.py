"""A second implementation of the keys of a call (``static/js/call_keys.js``), for the tests only.

Written from the description at the top of that file, and sharing nothing with it: the halves are sealed and opened by
the server's library (pyca's HPKE with the KEM MLKEM1024-P384), the derivations run on the standard library's HMAC. The
tests hold the two to each other: a tab of this file and a tab of the page come to the same secrets.
"""

from __future__ import annotations

import base64
import hashlib
import os
import struct
from dataclasses import dataclass, field

import hybrid_wrap_v3_reference as hybrid
from call_frames_reference import fields, hkdf
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT = 1
HALF_BYTES = 1665 + 32 + 16
EMPTY = b""


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def unurl(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sha384(raw: bytes) -> bytes:
    return hashlib.sha384(raw).digest()


def key_from_seed(seed: bytes) -> hybrid.HybridKey:
    """draft-irtf-cfrg-concrete-hybrid-kems: SHAKE-256 of the seed gives the ML-KEM seed, then the P-384 scalar."""
    out = hashlib.shake_256(seed).digest(64 + 48)
    return hybrid.HybridKey(out[:64], out[64:])


def _suite() -> hpke.Suite:
    return hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)


def fingerprint(name: str) -> str:
    """A certificate's fingerprint for a test, as a session text writes it (RFC 8122)."""
    return "sha-256 " + hashlib.sha256(name.encode()).digest().hex(":").upper()


def session(*fingerprints: str) -> str:
    """A session text with these fingerprints, one for each of its media."""
    lines = ["v=0", "o=- 1 2 IN IP4 127.0.0.1", "s=-", "t=0 0"]
    for at, one in enumerate(fingerprints):
        lines += [f"m={('audio', 'video')[at % 2]} 9 UDP/TLS/RTP/SAVPF 111", f"a=mid:{at}", f"a=fingerprint:{one}",
                  "a=setup:actpass"]
    return "\r\n".join([*lines, ""])


def certificate_in(message: dict) -> str | None:
    return message["sdp"].split("a=fingerprint:")[1].split("\r\n")[0] if "sdp" in message else None


def _of_certificate(kind: str, one: str | None) -> list:
    assert (kind == "direct") == (one is not None), "a direct connection has certificates, the other kind has none"
    return [sha384(one.encode("ascii"))] if one else []


def about(kind: str, call: str, first: str, second: str, number: int, certificate: str | None = None) -> list:
    """What both sides know when the first half is sealed. The certificate is that of the first, in a direct one."""
    return [bytes([FORMAT]), kind.encode(), call.encode(), unurl(first), unurl(second), struct.pack(">I", number),
            *_of_certificate(kind, certificate)]


def about_both(first: list, number: int, first_half: bytes, certificate: str | None = None) -> list:
    """The certificate is that of the second."""
    return [*first, struct.pack(">I", number), sha384(first_half), *_of_certificate(first[1].decode(), certificate)]


def half_info(context: list) -> bytes:
    return hybrid.info_for("dv-call-half", fields(*context))


def seal_half(public_key: bytes, context: list, value: bytes) -> bytes:
    return _suite().encrypt(value, hybrid.check_public_key(public_key), info=half_info(context))


def open_half(key: hybrid.HybridKey, context: list, half: bytes) -> bytes:
    return _suite().decrypt(half, key.library_key(), info=half_info(context))


def pair_secret(first: bytes, second: bytes, context: list, first_half: bytes, second_half: bytes) -> bytes:
    salt = sha384(fields(*context, first_half, second_half))
    return hkdf("sha384", first + second, salt, b"dv-call-pair v1", 32)


def _hash(before: list, people: list, names: tuple) -> bytes:
    ordered = sorted(people, key=lambda one: one["name"].encode("ascii"))
    return sha384(fields(*before, *[one[name].encode("utf-8") for one in ordered for name in names]))


def list_hash(people: list, keeper: str) -> bytes:
    return _hash([b"dv-call-list v1", keeper.encode("ascii")], people, ("person", "name"))


def people_hash(people: list) -> bytes:
    return _hash([b"dv-call-people v1"], people, ("person", "shown", "name"))


def wrap_key(pair: bytes, call: str, number: int, listed: bytes, keeper: str, receiver: str) -> bytes:
    return hkdf("sha384", pair, EMPTY, fields(b"dv-call-secret v1", call.encode(), struct.pack(">I", number), listed,
                                              unurl(keeper), unurl(receiver)), 32)


def mark(secret: bytes, call: str, number: int, listed: bytes) -> str:
    return url(hkdf("sha384", secret, EMPTY,
                    fields(b"dv-call-mark v1", call.encode(), struct.pack(">I", number), listed), 16))


def seal_secret(key: bytes, secret: bytes, nonce: bytes | None = None) -> str:
    nonce = nonce or os.urandom(12)
    return b64(nonce + AESGCM(key).encrypt(nonce, secret, None))


def open_secret(key: bytes, sealed: str) -> bytes:
    raw = base64.b64decode(sealed, validate=True)
    assert len(raw) == 60
    return AESGCM(key).decrypt(raw[:12], raw[12:], None)


def promise(call: str, number: int, name: str, listed: bytes, value: bytes) -> str:
    return url(sha384(fields(b"dv-call-check v1", call.encode(), struct.pack(">I", number), unurl(name), listed,
                             value)))


def code(call: str, number: int, listed: bytes, values: dict, name: str) -> str:
    """The number this one person reads aloud."""
    ordered = [values[one] for one in sorted(values)]
    digest = sha384(fields(b"dv-call-code v1", call.encode(), struct.pack(">I", number), listed, *ordered,
                           unurl(name)))
    digits = f"{int.from_bytes(digest[:8], 'big') % 10 ** 8:08d}"
    return f"{digits[:4]} {digits[4:]}"


@dataclass
class Tab:
    """A tab that follows the rules, with its random values open to the test."""

    call: str
    key: hybrid.HybridKey
    number: int = 0
    sent: dict = field(default_factory=dict)

    @classmethod
    def new(cls, call: str, seed: bytes | None = None) -> Tab:
        return cls(call, key_from_seed(seed or os.urandom(32)))

    @property
    def public_key(self) -> str:
        return b64(self.key.public_key)

    @property
    def name(self) -> str:
        return url(sha384(self.key.public_key))

    def certificate(self, kind: str) -> str | None:
        return fingerprint(self.name) if kind == "direct" else None

    def message(self, kind: str, half: bytes) -> dict:
        text = {"sdp": session(self.certificate(kind))} if kind == "direct" else {}
        return {"number": self.number, "half": b64(half), **text}

    def offer(self, kind: str, to: str, value: bytes | None = None) -> dict:
        self.number += 1
        raw = base64.b64decode(to)
        context = about(kind, self.call, self.name, url(sha384(raw)), self.number, self.certificate(kind))
        value = value or os.urandom(32)
        half = seal_half(raw, context, value)
        self.sent = {"context": context, "value": value, "half": half}
        return self.message(kind, half)

    def answered(self, message: dict) -> bytes:
        half = base64.b64decode(message["half"])
        context = about_both(self.sent["context"], message["number"], self.sent["half"], certificate_in(message))
        theirs = open_half(self.key, context, half)
        return pair_secret(self.sent["value"], theirs, context, self.sent["half"], half)

    def offered(self, kind: str, by: str, message: dict, value: bytes | None = None) -> tuple:
        """(the pair secret, the answer)."""
        raw = base64.b64decode(by)
        half = base64.b64decode(message["half"])
        first = about(kind, self.call, url(sha384(raw)), self.name, message["number"], certificate_in(message))
        theirs = open_half(self.key, first, half)
        self.number += 1
        context = about_both(first, self.number, half, self.certificate(kind))
        value = value or os.urandom(32)
        mine = seal_half(raw, context, value)
        return pair_secret(theirs, value, context, half, mine), self.message(kind, mine)


__all__ = ["InvalidTag", "Tab"]
