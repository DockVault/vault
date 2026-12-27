"""Bytes in the shape a browser writes for an encrypted note (app/core/note_encryption.py): nothing in them opens."""
import base64
import hashlib
import secrets
import uuid

from cryptography.hazmat.primitives import serialization as _s
from cryptography.hazmat.primitives.asymmetric import ec

from app.core import note_encryption as ne


def account_key() -> tuple:
    """(the public key as an account registers it, how a note names it), another one each time."""
    public = ec.generate_private_key(ec.SECP384R1()).public_key()
    point = public.public_bytes(_s.Encoding.X962, _s.PublicFormat.UncompressedPoint)
    return (public.public_bytes(_s.Encoding.PEM, _s.PublicFormat.SubjectPublicKeyInfo).decode("ascii"),
            hashlib.sha384(point).hexdigest())


# The key the people of a test have, unless it says otherwise.
PUBLIC_KEY, KEY_SHA384 = account_key()


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def key(header: bytes = ne.WRAP_HEADER) -> str:
    return b64(header + secrets.token_bytes(ne.WRAP_BYTES - len(header)))


def text(block: int = ne.SMALL_BLOCKS[0]) -> bytes:
    return ne.TEXT_HEADER + secrets.token_bytes(ne.sealed_bytes(block) - len(ne.TEXT_HEADER))


def sealed(block: int = ne.SMALL_BLOCKS[0], key_sha384: str = KEY_SHA384) -> dict:
    """As a page sends it, another one each time."""
    return {"key": key(), "text": b64(text(block)), "key_sha384": key_sha384}


def copy(for_key: str, from_key: str = KEY_SHA384, block: int = ne.SMALL_BLOCKS[0], revision: int = 1) -> dict:
    """The copy of an encrypted note as its sender's page makes it for the person whose key is ``for_key``."""
    return {"id": str(uuid.uuid4()), "revision": revision, "sender_key_sha384": from_key,
            "sealed": {"key": key(ne.COPY_WRAP_HEADER), "text": b64(text(block)), "key_sha384": for_key}}


def kept(block: int = ne.SMALL_BLOCKS[0], revision: int = 1) -> dict:
    """The columns of a note that hold one."""
    return {"sealed_key": key(), "sealed_text": text(block), "sealed_key_sha384": KEY_SHA384,
            "sealed_revision": revision}
