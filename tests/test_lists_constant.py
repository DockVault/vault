"""The lists' statements do not grow with the number of people, offline on the house's SQLite world.

The deployment of tests/_lists_world.py, seeded at 50 people and grown to 500; each list asked through the whole app
in process, warmed once and counted once at each size: the count at 50 equals the count at 500, as an administrator
and, where the list serves people, as a plain person. The time and bytes of each answer are printed, not asserted.
Every list is made here as a short one is; those that are made in a thread once they are long read the same rows some
at a time (tests/test_made_aside.py).
tests/test_lists_constant_pg.py does the same on PostgreSQL, with the plans of the indexes and the storage sums.
"""
import re
from collections import Counter

import pytest
import sqlalchemy as sa

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _lists_world as lw  # noqa: E402
from test_host_accounts import world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import long_lists  # noqa: E402
from app.core import rate_limiter as R  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def deployment(world, monkeypatch):
    engine = sa.create_engine(world.engine.url, connect_args={"check_same_thread": False})

    @sa.event.listens_for(engine, "connect")
    def _sqlite(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")
        connection.create_function("greatest", -1, lambda *values: max(values))
    monkeypatch.setattr(R.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 1, 0))
    monkeypatch.setattr(api, "_fire_offloop", lambda *a, **k: None)
    monkeypatch.setattr(long_lists, "AT_ONCE_ROWS", 10 ** 9)
    d = lw.People(world.engine, world.md.tables, engine)
    yield d
    engine.dispose()


# What SQLite cannot answer: the shares pushed to a person are found by JSONB containment (PostgreSQL's @>).
POSTGRESQL_ONLY = {"GET /shares/shared-with-me (person)"}


def _differ(measured, name):
    """The statements one size sent more often than the other: (at 500 and not 50, at 50 and not 500)."""
    small, large = (Counter(re.sub(r"\((\?|%\(\w+\)s)(, (\?|%\(\w+\)s))*\)", "(...)", statement)
                            for statement in measured.statements[name][size]) for size in lw.SIZES)
    return large - small, small - large


def test_each_lists_statements_at_50_people_equal_those_at_500(deployment):
    measured = lw.measure(deployment)
    assert set(measured.counts) == set(lw.LIST_NAMES)
    grew = {name: (at[lw.SIZES[0]][1], at[lw.SIZES[1]][1], _differ(measured, name))
            for name, at in measured.counts.items()
            if name not in POSTGRESQL_ONLY and at[lw.SIZES[0]][1] != at[lw.SIZES[1]][1]}
    assert grew == {}, grew
    refused = {name: (at[lw.SIZES[0]][0], at[lw.SIZES[1]][0]) for name, at in measured.counts.items()
               if name not in POSTGRESQL_ONLY and (at[lw.SIZES[0]][0] != 200 or at[lw.SIZES[1]][0] != 200)}
    assert refused == {}, refused
