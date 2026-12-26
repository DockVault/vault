"""When the Activity log says that a shared vault was opened.

Someone who reaches a vault only through a share leaves the row "Shared vault opened" (share_opened) each time they
open it. The web app then asks the same route again every 20 seconds, with the header X-Access-Check, to notice that
the access was taken away. Nobody opened anything then, and a row for each question buried the ones that say something.

The header alone decides nothing, because anyone can send it: a question writes no row only where this sign-in's
opening of this vault from this address is on record already. So a script that sends the header from its first request
on leaves its row too, and a sign-in that is used from somewhere else, as a stolen one would be, leaves a row that says
from where. The record is kept for an hour and a question does not make it last longer: a vault that stays open leaves
a row an hour. While the cache cannot be asked every question writes its row, as an opening does: too many rows for a
while, never one too few.
"""
from __future__ import annotations

import hashlib
from typing import Optional

from app.core import redis_guard

KEY = "share:opened:"
ON_RECORD_SECONDS = 3600


def _redis():
    from app.core.database import redis_client
    return redis_client


def _key(sign_in: str, vault_id, address: Optional[str]) -> str:
    """The sign-in and the address as one digest, so that the cache holds neither."""
    who = hashlib.sha256(f"{sign_in}\n{address or ''}".encode()).hexdigest()
    return f"{KEY}{who}:{vault_id}"


def to_record(sign_in: Optional[str], vault_id, address: Optional[str], *, asking_again: bool) -> bool:
    """Whether this read of a shared vault's details is written to the Activity log. ``asking_again``: the request says
    that it only checks whether the access still stands (X-Access-Check). ``sign_in``: which sign-in asks, by a name
    that stays the same while its session is renewed."""
    if not asking_again or not sign_in:
        return True
    return not redis_guard.best_effort("share_openings.to_record",
                                       lambda: _redis().exists(_key(sign_in, vault_id, address)), default=0)


def on_record(sign_in: Optional[str], vault_id, address: Optional[str]) -> None:
    """The row of this sign-in's opening of the vault is written: the questions that follow leave none for an hour."""
    if sign_in:
        redis_guard.best_effort("share_openings.on_record",
                                lambda: _redis().set(_key(sign_in, vault_id, address), "1",
                                                     ex=ON_RECORD_SECONDS))
