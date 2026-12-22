"""A second implementation of the frames a call seals (``static/js/call_frames.worker.js``), for the tests only.

Written from RFC 9605 (SFrame) and from the description at the top of the worker, and sharing nothing with it: the
derivations run on the standard library's HMAC, AES-256-GCM is pyca's. The tests hold this to the RFC's own vectors
first, and then hold the two implementations to each other: each opens what the other seals.

    clear bytes (pictures only) | header: key number, counter | sealed part | tag, 16 bytes

The sealed part of sound is its length in two bytes, the sound, and zeros up to one of a few sizes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT = 1
SFRAME_SUITE = 0x0005       # AES_256_GCM_SHA512_128, RFC 9605 section 4.5
MICROPHONE, CAMERA, SCREEN = 0, 1, 2
TAG_BYTES = 16

SOUND_SIZES = (170, 340, 680, 1360)

# The first ten bytes of a VP8 picture that stands alone (RFC 6386, section 9.1): the frame tag with 0 in its lowest
# bit, the start code 9d 01 2a, then the width and the height, 640 x 360 here.
WHOLE_PICTURE = bytes.fromhex("50420f9d012a8002" "6801")
# A picture that builds on the one before it: 1 in the lowest bit.
LATER_PICTURE = bytes.fromhex("51")


def hkdf(hash_name: str, key: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869."""
    prk = hmac.new(salt or b"\0" * hashlib.new(hash_name).digest_size, key, hash_name).digest()
    out, block, count = b"", b"", 0
    while len(out) < length:
        count += 1
        block = hmac.new(prk, block + info + bytes([count]), hash_name).digest()
        out += block
    return out[:length]


def fields(*values: bytes) -> bytes:
    """Each value behind its length in two bytes."""
    return b"".join(struct.pack(">H", len(v)) + v for v in values)


def key_name(seed: str) -> str:
    """A key name for a test: 48 bytes in base64url, as SHA-384 of a public key is."""
    return base64.urlsafe_b64encode(hashlib.sha384(seed.encode()).digest()).decode("ascii")


def name_bytes(name: str) -> bytes:
    return base64.urlsafe_b64decode(name)


# ---- RFC 9605 ------------------------------------------------------------------------------------------------------

def header(key_number: int, counter: int) -> bytes:
    """Section 4.3."""
    def part(value):
        if value < 8:
            return value, b""
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        return 8 | (len(raw) - 1), raw
    k, key_raw = part(key_number)
    c, counter_raw = part(counter)
    return bytes([k << 4 | c]) + key_raw + counter_raw


def read_header(data: bytes) -> tuple:
    """(key number, counter, length of the header)."""
    at = 1

    def part(nibble):
        nonlocal at
        if not nibble & 8:
            return nibble & 7
        length = (nibble & 7) + 1
        raw = data[at:at + length]
        assert len(raw) == length, "the header runs past the end"
        at += length
        return int.from_bytes(raw, "big")
    key_number = part(data[0] >> 4)
    counter = part(data[0] & 15)
    return key_number, counter, at


def sframe_key(base_key: bytes, key_number: int) -> tuple:
    """Section 4.4.2: (key, salt)."""
    tail = struct.pack(">QH", key_number, SFRAME_SUITE)
    return (hkdf("sha512", base_key, b"", b"SFrame 1.0 Secret key " + tail, 32),
            hkdf("sha512", base_key, b"", b"SFrame 1.0 Secret salt " + tail, 12))


def nonce(salt: bytes, counter: int) -> bytes:
    """Section 4.4.3, with erratum 8321: the counter as 12 bytes, then the two together."""
    return bytes(a ^ b for a, b in zip(salt, counter.to_bytes(12, "big")))


def sframe_seal(base_key: bytes, key_number: int, counter: int, metadata: bytes, plain: bytes) -> bytes:
    key, salt = sframe_key(base_key, key_number)
    head = header(key_number, counter)
    return head + AESGCM(key).encrypt(nonce(salt, counter), plain, head + metadata)


def sframe_open(base_key: bytes, metadata: bytes, data: bytes) -> bytes:
    key_number, counter, length = read_header(data)
    key, salt = sframe_key(base_key, key_number)
    return AESGCM(key).decrypt(nonce(salt, counter), data[length:], data[:length] + metadata)


# ---- The frames of a call --------------------------------------------------------------------------------------------

def direct_base(secret: bytes, sender: str, receiver: str) -> bytes:
    return hkdf("sha384", secret, b"", fields(b"dv-call-direct v1", name_bytes(sender), name_bytes(receiver)), 32)


def server_base(secret: bytes, call: str, number: int, list_hash: bytes, sender: str) -> bytes:
    return hkdf("sha384", secret, b"", fields(b"dv-call-sender v1", call.encode("ascii"), struct.pack(">I", number),
                                              list_hash, name_bytes(sender)), 32)


def filled(sound: bytes, size: int | None = None) -> bytes:
    """Sound as it is sealed: filled up to the first size that holds it, or to the one that is asked for."""
    if size is None:
        steps = [*SOUND_SIZES, *range(2 * SOUND_SIZES[-1], 1 << 17, SOUND_SIZES[-1])]
        size = next(step for step in steps if step >= len(sound))
    return struct.pack(">H", len(sound)) + sound.ljust(size, b"\0")


def unfilled(plain: bytes) -> bytes:
    length, = struct.unpack(">H", plain[:2])
    sound, rest = plain[2:2 + length], plain[2 + length:]
    assert 0 < length == len(sound), "the length does not fit"
    assert not rest.strip(b"\0"), "filling that is not zero"
    return sound


@dataclass
class Sender:
    """One person's sending side under one secret."""

    base: bytes
    number: int = 0
    version: int = FORMAT

    def seal(self, source: int, counter: int, frame: bytes, clear: int | None = None, size: int | None = None) -> bytes:
        """``size``: what sound is filled up to, when not to the usual one."""
        if clear is None:
            clear = clear_bytes(source, frame)
        if source == MICROPHONE:
            frame = filled(frame, size)
        return self.seal_as_it_is(source, counter, frame, clear)

    def seal_as_it_is(self, source: int, counter: int, frame: bytes, clear: int = 0) -> bytes:
        return frame[:clear] + sframe_seal(self.base, 4 * self.number + source, counter,
                                           bytes([self.version]) + frame[:clear], frame[clear:])

    def open(self, picture: bool, data: bytes) -> tuple:
        """(source, counter, frame)."""
        clear = clear_bytes(CAMERA if picture else MICROPHONE, data)
        key_number, counter, _ = read_header(data[clear:])
        assert key_number // 4 == self.number, "sealed under another secret's number"
        frame = data[:clear] + sframe_open(self.base, bytes([self.version]) + data[:clear], data[clear:])
        return key_number % 4, counter, frame if picture else unfilled(frame)


def clear_bytes(source: int, frame: bytes) -> int:
    if source == MICROPHONE:
        return 0
    return 1 if frame[0] & 1 else 10
