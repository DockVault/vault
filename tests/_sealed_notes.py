"""Bytes in the shape a browser writes for an encrypted note (app/core/note_encryption.py): nothing in them opens."""
import base64
import secrets

from app.core import note_encryption as ne


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def key() -> str:
    return b64(ne.WRAP_HEADER + secrets.token_bytes(ne.WRAP_BYTES - len(ne.WRAP_HEADER)))


def text(block: int = ne.SMALL_BLOCKS[0]) -> bytes:
    return ne.TEXT_HEADER + secrets.token_bytes(ne.sealed_bytes(block) - len(ne.TEXT_HEADER))


def sealed(block: int = ne.SMALL_BLOCKS[0]) -> dict:
    """As a page sends it, another one each time."""
    return {"key": key(), "text": b64(text(block))}
