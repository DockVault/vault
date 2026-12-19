"""Usernames are told apart without regard to case when an account is made: a new account may not take a username
that another account holds in another case, so "Bob" is not made beside "bob". On a page, in a record, said aloud,
the two read as one person.

A sign-in takes a username with its letters A to Z in any case (find_user_by_username): the account whose username it
is exactly, else the one account whose username it is with only those letters in another case. Every other character
is matched as stored. Python and the database fold letters outside A to Z differently (the capital I with a dot above,
the Greek final sigma, the German sharp s), so a name one of them took for an account's and the other for nobody's
would be answered and counted apart from the account's other names, which tells an account from a name that is none.
Only the fold both agree on is used: here, for an address typed at a sign-in (app/core/email_identity.py
find_user_by_email_as_typed), and for the count of every attempt (folded, app/services/auth_service.py counted_name).
Accounts that already hold such a pair keep their names: nothing here renames or refuses them, and each still signs in
under its own, typed exactly; typed in a third case, the name is no account's. A temporary administrator signs in by
its drawn name exactly as drawn (app/core/run_admins.py): it is never found in another case. The lookups that name one
account for other purposes (a contact found by its exact name, an erase) still compare a username byte for byte.

A new name is judged by the database's own fold (``lower()``) on both sides, as app/core/email_identity.py judges an
address, which folds the letters A to Z and more besides: a name a sign-in would take for another account's is never
made. The index on ``lower(username)`` is not unique (a pair made before stays); the check below runs under the
places' turn every path that makes an account takes (app/core/host_accounts.py check_a_place), so two accounts made at
once in two cases are told apart there. A sign-in asks the database for the names its fold matches, through that
index, and keeps those that ``folded`` matches. That asks the database's ``lower()`` to fold A to Z as ``folded`` does,
which every character type but the Turkish and Azeri ones does (there the capital I folds to a dotless i): a
PostgreSQL of one's own must not use those (docs/guides/hardening.md).
"""
from sqlalchemy import func

from app.core.models import User

_CAPITALS = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def folded(name):
    """``name`` with its capitals A to Z made small and nothing else changed: the fold a sign-in compares usernames
    by. Anything that is not text is returned as it is."""
    return name.translate(_CAPITALS) if isinstance(name, str) else name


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


def the_one_named(rows, name):
    """Of ``rows``, the account a sign-in by ``name`` is for, or None. Only the accounts whose username is ``name``
    with its letters A to Z in some case are counted (folded): the one whose username is ``name`` exactly; else the
    only one, unless it is a temporary administrator (found by its drawn name exactly, never in another case); None
    when none is, or when two or more are and none exactly (two accounts that differ only in case, a pair made
    before: neither is chosen).

    Such a pair still shows: its name typed in a third case is no account's, so its failures count under the
    stand-in locks of the name as counted (``folded``), while each name typed exactly counts against its own
    account's locks. Once the throttle's window has passed and those locks still hold, the exact name with its
    capitals made small is answered by its account's password check where a name that is no account is refused, so
    the answers tell that a pair exists. Accepted: only pairs made before such pairs were refused, which nothing makes
    now."""
    rows = [u for u in rows if folded(u.username) == folded(name)]
    exact = [u for u in rows if u.username == name]
    if exact:
        return exact[0]
    if len(rows) != 1:
        return None
    from app.core import run_admins
    return None if run_admins.is_one(rows[0]) else rows[0]


def find_user_by_username(db, name):
    """The account a username typed at a sign-in names (the_one_named), or None. One statement, through the index on
    ``lower(username)``, whether or not one matches and whatever case the name is typed in; of the names the
    database's fold matches, only those ``folded`` matches are kept."""
    if not isinstance(name, str) or not name:
        return None
    return the_one_named(db.query(User).filter(same_username(User.username, name)).all(), name)


def username_in_use(db, name, exclude_user_id=None) -> bool:
    """Whether an account holds ``name`` in any case."""
    return username_holder(db, name, exclude_user_id) is not None


def exists_words(name, holder) -> str:
    """What an administrator is told when ``name`` cannot be made because the account named ``holder`` has it, the
    same or in another case (no closing stop: each caller ends the sentence as its own words do)."""
    if holder == name:
        return f"Username '{name}' already exists"
    return f"Username '{name}' already exists as '{holder}': two usernames may not differ only in upper and lower case"
