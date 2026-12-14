"""Temporary administrators: an account the host makes for one run of the administration on demand, for the person
who works in it, and that ends with the run (app/core/admin_run.py has the run).

Such an account is marked by ``users.admin_run_id``, the id of the run it was made for, set once when it is made and
never changed. Whether an account is one is read from that column, never from its name.

Its name is drawn: ``run-admin-`` and 20 lowercase hexadecimal characters. So that no person's name is ever taken for
one, or one for a person's:
  * no new account, invitation or provider's name may start with ``run-admin-`` (has_prefix, NFKC and casefold, as
    every new name is judged against a look-alike), unless the account is made for a run;
  * the places that meet a name before any account is found (an invitation's fixed name at its acceptance, the erase
    of a person's records by name) refuse exactly the drawn form, as typed (looks_like_one): a name that only starts
    with the prefix, which an earlier release let an account take, is a person's name as any other.
"""
import re
import unicodedata

PREFIX = "run-admin-"
DRAWN = re.compile(r"run-admin-[0-9a-f]{20}")
# A run's id, as app/core/admin_run.py reads one: 32 lowercase hexadecimal characters.
RUN_ID = re.compile(r"[0-9a-f]{32}")

# Why a new name with the prefix is refused, said where a name is judged.
KEPT = f"usernames that start with '{PREFIX}' are kept for temporary administrators"


def has_prefix(name) -> bool:
    """Whether ``name`` starts with the prefix, in any case or width (NFKC, then casefold): refused for every new
    name but a temporary administrator's own."""
    if not isinstance(name, str):
        return False
    return unicodedata.normalize("NFKC", name).casefold().startswith(PREFIX)


def looks_like_one(name) -> bool:
    """Whether ``name`` is of the drawn form, exactly as typed: the prefix and 20 lowercase hexadecimal
    characters."""
    return isinstance(name, str) and DRAWN.fullmatch(name) is not None


def is_run_id(value) -> bool:
    """Whether ``value`` is a run's id, which a temporary administrator's account carries."""
    return isinstance(value, str) and RUN_ID.fullmatch(value) is not None


def is_one(user) -> bool:
    """Whether ``user`` is a temporary administrator: an account made for a run (users.admin_run_id set)."""
    return getattr(user, "admin_run_id", None) is not None


def column_present(db) -> bool:
    """Whether ``db``'s users table has the column that marks a temporary administrator. What answers before the app
    (the host's status) may run before the first start of the release that adds it; remembered once found."""
    from app.core.rollback_markers import _has_column
    return _has_column(db, "users", "admin_run_id")


def open_run_id(db):
    """The id of the run the record shows open, or None: read without a lock (admin_run.recorded)."""
    from app.core import admin_run
    value = admin_run.recorded(db)
    return value.get("run") if admin_run.is_open(value) else None


def counts(db) -> dict:
    """``{"current": n, "left_over": k}``: the temporary administrators of the open run, and those of every other
    run, still in the database (active or not) until they are removed. Both 0 on a database without the column."""
    from sqlalchemy import func
    from app.core.models import User
    if not column_present(db):
        return {"current": 0, "left_over": 0}
    run = open_run_id(db)
    every = db.query(func.count(User.id)).filter(User.admin_run_id.isnot(None)).scalar() or 0
    current = (db.query(func.count(User.id)).filter(User.admin_run_id == run).scalar() or 0) if run else 0
    return {"current": int(current), "left_over": int(every) - int(current)}
