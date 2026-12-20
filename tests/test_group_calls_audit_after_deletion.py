"""A group call's audit row after its account was deleted, offline (app/core/group_calls.py, audit).

A leave noticed that the account leaving had been deleted while the request ran: the row naming it failed on the
account's key, the write was given up as best-effort, but the session was left as the failure left it, and the
request's next query (telling the others) failed, so the leave answered 500. Now the row of an account no longer
there is not written, and a write of its own that fails is rolled back, so the request goes on; a row added to the
caller's own transaction is left to the caller.

The session is a real one, on SQLite: the accounts table as the models have it, and a table the stand-in audit logger
writes to, which fails as the audit table's key to the accounts does when the account is gone.
"""
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import declarative_base, sessionmaker

from _bare_api_env import set_bare_api_env

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
set_bare_api_env()

from app.core import group_calls as gc  # noqa: E402
from app.core.models import User  # noqa: E402
from app.services import audit_logger  # noqa: E402

pytestmark = pytest.mark.unit

Rows = declarative_base()


class Row(Rows):
    """What the stand-in logger writes: the account's id, unique, as an audit row's key to an account must be found."""
    __tablename__ = "rows_written"
    n = sa.Column(sa.Integer, primary_key=True)
    user_id = sa.Column(sa.String(64))


# The accounts table as the models have it (its columns and their types; no other table's keys).
USERS = sa.Table(User.__tablename__, sa.MetaData(), *[sa.Column(c.name, c.type, primary_key=c.primary_key)
                                                      for c in User.__table__.columns])


@pytest.fixture
def db(tmp_path):
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'audit.db'}")
    USERS.metadata.create_all(engine)
    Rows.metadata.create_all(engine)
    with engine.begin() as c:
        c.execute(sa.insert(Row).values(n=1, user_id="taken"))
    session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    yield session
    session.close()
    engine.dispose()


def _account(db) -> SimpleNamespace:
    uid = uuid.uuid4()
    db.execute(sa.insert(USERS).values(id=uid))
    db.commit()
    return SimpleNamespace(id=uid, username="ada")


@pytest.fixture
def logger(monkeypatch):
    """A stand-in AuditLogger. Its own writes commit; a row naming an account not in the accounts table fails at that
    commit, as the audit table's key does (``race``: every write fails, as for an account deleted between the check
    and the write). ``add_only`` rows are built by build_row, which fails when ``broken``."""
    seen = {"writes": 0, "race": False, "broken": False}

    class Logger:
        def __init__(self, db):
            self.db = db

        def log_action(self, *, user=None, **_kw):
            seen["writes"] += 1
            there = self.db.execute(sa.select(USERS.c.id).where(USERS.c.id == user.id)).first()
            self.db.add(Row(n=None if there and not seen["race"] else 1, user_id=str(user.id)))
            self.db.commit()

        def build_row(self, **_kw):
            if seen["broken"]:
                raise RuntimeError("no row")
            return Row(user_id="server")

    monkeypatch.setattr(audit_logger, "AuditLogger", Logger)
    return seen


CALL = SimpleNamespace(id=uuid.uuid4(), kind="video", conversation_id=uuid.uuid4())


def _goes_on(db) -> int:
    """The request's next query, as telling the others is."""
    return db.execute(sa.select(sa.func.count()).select_from(Row)).scalar()


def test_the_row_of_an_account_still_there_is_written(db, logger):
    ada = _account(db)
    gc.audit(db, gc.LEFT_ACTION, CALL, user=ada, ip=None, outcome="left")
    assert logger["writes"] == 1 and _goes_on(db) == 2


def test_no_row_is_written_for_an_account_deleted_while_its_leave_ran_and_the_request_goes_on(db, logger):
    gone = SimpleNamespace(id=uuid.uuid4(), username="bob")
    gc.audit(db, gc.LEFT_ACTION, CALL, user=gone, ip=None, outcome="left")
    assert logger["writes"] == 0
    assert _goes_on(db) == 1


def test_a_write_that_fails_is_rolled_back_and_the_request_goes_on(db, logger):
    """The account deleted between the check and the write: the write fails, and is rolled back."""
    ada = _account(db)
    logger["race"] = True
    gc.audit(db, gc.LEFT_ACTION, CALL, user=ada, ip=None, outcome="left")
    assert logger["writes"] == 1
    assert _goes_on(db) == 1


def test_a_row_added_to_the_callers_transaction_that_fails_leaves_the_callers_change(db, logger):
    """With ``add_only`` the row belongs to the caller's transaction: its failure rolls back nothing of the caller's,
    which commits what it changed."""
    logger["broken"] = True
    db.add(Row(n=5, user_id="the caller's change"))
    gc.audit(db, gc.CLOSED_ACTION, CALL, add_only=True, outcome="everyone silent", seconds=3)
    db.commit()
    assert db.execute(sa.select(Row.user_id).where(Row.n == 5)).scalar() == "the caller's change"
