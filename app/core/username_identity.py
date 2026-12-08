"""Usernames are told apart without regard to case when an account is made: a new account may not take a username
that another account holds in another case, so "Bob" is not made beside "bob". On a page, in a record, said aloud,
the two read as one person.

Sign-in still compares a username byte for byte, as it always did, and so do the lookups that name one account (a
contact found by its exact name, an erase). Accounts that already hold such a pair keep their names: nothing here
renames or refuses them, and each still signs in under its own.

Both sides are folded by the database (``lower()``), as app/core/email_identity.py folds an address: one meaning of
"the same name", the database's, never Python's beside it. There is no unique index on ``lower(username)``; the
check below runs under the places' turn every path that makes an account takes (app/core/host_accounts.py
check_a_place), so two accounts made at once in two cases are told apart there.
"""
from sqlalchemy import func

from app.core.models import User


def same_username(column, name):
    """The condition that ``column`` holds ``name`` in any case, both folded by the database."""
    return func.lower(column) == func.lower(name)


def username_holder(db, name, exclude_user_id=None):
    """The username an account holds that is ``name`` in any case (as stored: ``name`` itself when an account holds
    it byte for byte), or None. ``exclude_user_id``: an account not to count (the one being made, already
    written)."""
    if not name:
        return None
    query = db.query(User.username).filter(same_username(User.username, name))
    if exclude_user_id is not None:
        query = query.filter(User.id != exclude_user_id)
    held = sorted(found for (found,) in query.all())       # none or one, but where an older pair holds it
    if not held:
        return None
    return name if name in held else held[0]


def username_in_use(db, name, exclude_user_id=None) -> bool:
    """Whether an account holds ``name`` in any case."""
    return username_holder(db, name, exclude_user_id) is not None


def exists_words(name, holder) -> str:
    """What an administrator is told when ``name`` cannot be made because the account named ``holder`` has it, the
    same or in another case (no closing stop: each caller ends the sentence as its own words do)."""
    if holder == name:
        return f"Username '{name}' already exists"
    return f"Username '{name}' already exists as '{holder}': two usernames may not differ only in upper and lower case"
