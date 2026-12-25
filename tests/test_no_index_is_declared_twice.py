"""An index that says what another one of its table says already costs room and writing and finds nothing faster.

It happens quietly: ``unique=True`` or a UNIQUE constraint makes an index of its own, and an ``Index`` for the same
columns beside it is a second one. The ones that exist are small, and taking them out of every database is not worth a
step at the update, so they are named here. No new one may join them.
"""
import pytest
from sqlalchemy import PrimaryKeyConstraint, UniqueConstraint
from sqlalchemy.dialects import postgresql

from app.core.models import Base

pytestmark = pytest.mark.unit

KNOWN = {
    "idx_account_invitation_prefix", "idx_emailchangecode_user", "idx_logpulltoken_prefix",
    "idx_rate_limit_identifier", "idx_receiver_vault", "idx_session_token", "idx_temp_cred_username",
    "idx_user_email", "idx_user_endpoint", "idx_user_keypair_user", "idx_user_username",
    "idx_vault_key_history_vault_version",
}


def _said(expression):
    return str(expression.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))


def _of(table):
    """Every index of a table as (columns in their order, condition, kind), with its name."""
    for one in table.constraints:
        if isinstance(one, (PrimaryKeyConstraint, UniqueConstraint)) and len(one.columns):
            yield (tuple(_said(c) for c in one.columns), "", "btree"), one.name or f"a constraint of {table.name}"
    for one in table.indexes:
        options = one.dialect_options["postgresql"]
        where = options.get("where")
        ops = tuple(sorted((options.get("ops") or {}).items()))
        yield ((tuple(_said(e) for e in one.expressions), "" if where is None else _said(where),
                (options.get("using") or "btree") + (str(ops) if ops else "")), one.name)


def _twice(tables):
    found = {}
    for table in tables:
        same = {}
        for what, name in _of(table):
            same.setdefault(what, []).append(name)
        found.update({tuple(sorted(names)): table.name for names in same.values() if len(names) > 1})
    return found


def test_no_table_declares_an_index_it_has_already():
    new = {names: table for names, table in _twice(Base.metadata.tables.values()).items()
           if len(names) > 2 or not KNOWN & set(names)}
    assert not new, f"the same index under two names: {new}"


def test_the_ones_that_are_known_are_still_there():
    """A name that is no longer declared twice leaves the list, so that it cannot hide a new one."""
    there = {name for names in _twice(Base.metadata.tables.values()) for name in names}
    assert KNOWN <= there, f"no longer declared twice: {sorted(KNOWN - there)}"
