"""Whether somebody who is made an administrator chooses a new password, and why.

Every promotion asks for one, unless whoever promotes says that it is not needed (``choose_new_password`` false in the
four requests that promote). The vault does not take that word in three cases, for the password may be somebody
else's (:func:`why`): somebody else set it, or set one that ended within the last 14 days (app/core/password_origin.py);
or whoever was signed in to the account changed its email address, and nobody but the account says whose the new one is
(app/core/unproven_address.py). An administrator's correction of such an address within the last 14 days
does not end that: it says whose the address is now, and nothing of who chose the password. An account that has no
password anybody can type (its person signs in through their organisation, say) needs its first one.

What follows is one and the same (api_server._take_back_password_at_promotion): the password stops working, the
sessions end, and the person chooses a new one with a link. Reads only.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

NO_PASSWORD, SET_BY_OTHER, LATELY_SET_BY_OTHER = "no_password", "set_by_other", "lately_set_by_other"
ADDRESS_CHANGED, ASKED = "address_changed", "asked"
# Whoever promotes cannot leave the new password out.
NEEDED = (SET_BY_OTHER, LATELY_SET_BY_OTHER, ADDRESS_CHANGED)


def why(db, user, now: Optional[datetime] = None) -> str:
    """Why ``user`` chooses a new password when they are made an administrator: ``ASKED`` where nothing but whoever
    promotes asks for it, who may leave it out."""
    from app.core import password_origin, unproven_address
    if password_origin.nobody_knows(user):
        return NO_PASSWORD
    if password_origin.is_set_by_other(user):
        return SET_BY_OTHER
    if password_origin.lately_set_by_other(user, now):
        return LATELY_SET_BY_OTHER
    if unproven_address.chosen_by_the_account(user) or corrected_lately(db, user, now):
        return ADDRESS_CHANGED
    return ASKED


def corrected_lately(db, user, now: Optional[datetime] = None) -> bool:
    """Whether an administrator changed, within the last 14 days, an address that the account itself had put there."""
    from app.core import credential_changes as cc
    return any((move.payload or {}).get("old_chosen") or (move.payload or {}).get("old_unproven")
               for move in cc.email_changes_in_window(db, user.id, now))
