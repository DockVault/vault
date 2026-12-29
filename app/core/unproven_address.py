"""An address the account itself changed to while somebody else may have known its password.

A change of one's own address asks for the current password, and no more where the vault sends no code. While
somebody else may know that password (app/core/password_origin.py, known_since), the change says nothing of who made
it, and neither does a code typed from the new mailbox: whoever was signed in chose both. So the account keeps when
that happened, and which address it had before (``users.email_unproven_at``, ``users.email_unproven_before``), and no
link to choose a password is mailed there (api_server._self_service_reset_destination). An administrator hands such a
link over instead.

Written by the two routes of an account's own change (:func:`change_by_the_account`). Any other change of the address
clears it (email_confirmation.address_changed, a listener on the column): the account holds another address then. Where
an administrator made that change, its record keeps that the address before was such a one
(credential_changes.applied_email_payload), and for as long as the record counts no link is mailed to either.

The time ends 14 days after a password of the person's own, and whoever chose that one may have been somebody else. So
where somebody else ever set a password of the account, the first address before stays on it also when the change came
later, or was confirmed with a code since (:func:`chosen_by_the_account`): a code shows that whoever is signed in
reads the mailbox, and no more. It stops no link of "Forgot your password?". Whoever makes the account an
administrator is told of it, and hands the link over if the password is taken back.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

COLUMNS = ("email_unproven_at", "email_unproven_before")


def stands(user) -> bool:
    """Whether the address ``user`` holds now was put there by the account in that time."""
    return getattr(user, "email_unproven_at", None) is not None


def chosen_by_the_account(user) -> bool:
    """Whether the account put the address it holds there itself, in that time or at any time after it."""
    return any(getattr(user, column, None) is not None for column in COLUMNS)


def no_link_by_mail(user, now: Optional[datetime] = None) -> bool:
    """Whether no link to choose a password is mailed to the address ``user`` holds. Until the person has had a
    password of their own for as long as password_origin counts; for an administrator's account until the person has
    confirmed the address (proven_by_the_person) or changed it."""
    from app.core import password_origin
    from app.core.admin_power import holds_admin_role
    return stands(user) and (password_origin.known_since(user, now) is not None or holds_admin_role(user))


def change_by_the_account(user, address, now: Optional[datetime] = None) -> bool:
    """Give ``user`` the address (None: none) its own session asked for, in the caller's transaction and in the
    account's turn, and note it when somebody else may know the password. The first address of several stays noted ("":
    there was none), after that time too; one that is back to it is as it was before, and is not noted. Returns whether
    it is noted now."""
    from app.core import password_origin
    from app.core.email_confirmation import _folded
    before = user.email
    noted = (getattr(user, "email_unproven_at", None), getattr(user, "email_unproven_before", None))
    user.email = address                                    # the listener clears the note
    if _folded(address) != _folded(before):
        first = noted[1] if any(one is not None for one in noted) else before
        if _folded(address) == _folded(first):
            noted = (None, None)
        elif password_origin.known_since(user, now) is None:
            noted = (None, (first or "") if getattr(user, "password_known_since", None) is not None else None)
        else:
            noted = (now or datetime.now(timezone.utc).replace(tzinfo=None), first)
    user.email_unproven_at, user.email_unproven_before = noted
    return stands(user)


def can_be_proven_now(user) -> bool:
    """Whether a code typed from the mailbox would prove the address now: the person has had a password of their own
    for as long as password_origin counts, so whoever is signed in is the person."""
    from app.core import password_origin
    return stands(user) and password_origin.known_since(user) is None


def proven_by_the_person(user) -> None:
    """The person typed the code sent to the address the account holds. The address before stays noted."""
    if can_be_proven_now(user):
        user.email_unproven_at, user.email_unproven_before = None, user.email_unproven_before or ""
