"""The room an upload in pieces needs until it is stored, asked before anything of it is sent.

The finish writes the whole file while its pieces still lie beside it (they stay until the file has its row, for a
finish asked again), so an upload of N bytes needs N for its pieces and N for the file. Asked for N alone, one larger
than half of what was free was taken whole and refused at its end, each time it was sent.

Uploads at work (a piece in the last AT_WORK) will need the room for their files too. Each counts with as many bytes as
it has sent, never with what it only declared: a file somebody declares and does not send keeps nobody out, neither from
an account nor from an upload link. That is never more than it still needs. So several large ones begun in the same
minute may all pass, and one of them finds no room at its end.

This is a look ahead, not a reservation: copies, SFTP and the database write to the same volume. The checks as the bytes
are written stay (app/core/free_space.py), and a finish that finds no room keeps the upload and is asked again.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional

from app.core import free_space

AT_WORK = timedelta(minutes=15)


@dataclass(frozen=True)
class Short:
    needed: int
    left: int


def needed(size: int, received: int = 0) -> int:
    """What is still to be written until an upload of ``size`` bytes is stored, ``received`` of them here."""
    return 2 * size - min(size, max(0, received))


def promised(db, besides=None) -> int:
    """The room the uploads at work have earned, but for the one of id ``besides``."""
    from sqlalchemy import func
    from app.core.models import ChunkedUploadSession as Upload
    now = datetime.utcnow()
    at_work = db.query(func.coalesce(func.sum(Upload.bytes_received), 0)).filter(
        Upload.status == 'active', Upload.expires_at > now, Upload.last_chunk_at > now - AT_WORK)
    if besides is not None:
        at_work = at_work.filter(Upload.id != besides)
    return int(at_work.scalar() or 0)


def short_of(db, size: int, *, received: int = 0, besides=None) -> Optional[Short]:
    """What an upload of ``size`` bytes needs and what it could have, when that is less; None when there is room, or the
    volume's floor is off or cannot be judged."""
    if free_space.room() is None:
        return None
    # First what is promised, then the disk: a piece that lands in between counts twice, never not at all.
    others = promised(db, besides)
    volume = free_space.room()
    if volume is None:
        return None
    mine, left = needed(size, received), volume.free - volume.floor - others
    return Short(needed=mine, left=max(0, left)) if mine > left else None


def refusal_text(short: Short) -> str:
    """What a person of the vault is told. The sender of an upload link never is."""
    from app.core import storage_quota
    needed_, left = storage_quota.format_bytes(short.needed), storage_quota.format_bytes(short.left)
    return (f"The vault's storage is nearly full. This upload needs {needed_} until it is stored, and {left} can be "
            "used. An administrator has to make room.")
