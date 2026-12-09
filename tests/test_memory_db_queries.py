"""The in-memory test session's queries build as SQLAlchemy's do (tests/_memory_db.py), offline.

A SQLAlchemy query is never changed by a builder: ``filter``, ``order_by``, ``limit`` and the rest return a new
query, and code that drops that result (``q.filter(...)`` on a line of its own) runs the query unfiltered. If the
in-memory session changed its query in place instead, that code would filter here and not against the database,
and a test on the in-memory session would pass on a fault it exists to catch.
"""
from types import SimpleNamespace as NS

import pytest

from _memory_db import MemoryDB
from app.core.models import File

pytestmark = pytest.mark.unit


def _db():
    small = NS(id=1, vault_id="v", size_bytes=10)
    large = NS(id=2, vault_id="v", size_bytes=30)
    middle = NS(id=3, vault_id="v", size_bytes=20)
    return MemoryDB({File: [small, large, middle]}), small, large, middle


def test_a_dropped_filter_leaves_the_query_unfiltered_as_the_database_would():
    db, small, large, middle = _db()
    q = db.query(File)
    q.filter(File.size_bytes > 15)                      # the result is dropped
    assert q.all() == [small, large, middle]


def test_each_builder_returns_a_new_query_and_leaves_the_one_it_was_called_on():
    db, small, large, middle = _db()
    base = db.query(File)
    narrowed = base.filter(File.size_bytes > 15)
    ordered = narrowed.order_by(File.size_bytes)
    first_one = ordered.limit(1)
    skipped = ordered.offset(1)
    locked = base.with_for_update(skip_locked=True)
    assert [q is base for q in (narrowed, ordered, first_one, skipped, locked)] == [False] * 5
    assert base.all() == [small, large, middle]
    assert narrowed.all() == [large, middle]
    assert ordered.all() == [middle, large]
    assert first_one.all() == [middle]
    assert skipped.all() == [large]
    assert ordered.all() == [middle, large], "limit or offset changed the query they were called on"


def test_distinct_leaves_the_query_it_was_called_on_with_its_duplicates():
    one, same = NS(id=1, vault_id="v", size_bytes=10), NS(id=2, vault_id="v", size_bytes=10)
    db = MemoryDB({File: [one, same]})
    sizes = db.query(File.size_bytes)
    once = sizes.distinct()
    assert once is not sizes
    assert len(once.all()) == 1
    assert len(sizes.all()) == 2, "distinct changed the query it was called on"


def test_a_lock_is_taken_only_by_the_query_that_asked_for_it():
    db, small, large, middle = _db()
    base = db.query(File).filter(File.size_bytes > 15)
    locked = base.with_for_update()
    assert base.all() == [large, middle]
    assert not [entry for entry in db.log if entry[0] == "lock"], "the unlocked query took a lock"
    assert locked.all() == [large, middle]
    assert [entry for entry in db.log if entry[0] == "lock"] == [("lock", File, {})]


def test_two_queries_built_from_one_do_not_share_their_criteria():
    db, small, large, middle = _db()
    base = db.query(File).filter(File.vault_id == "v")
    big = base.filter(File.size_bytes > 25)
    tiny = base.filter(File.size_bytes < 15)
    assert big.all() == [large]
    assert tiny.all() == [small]
    assert base.count() == 3
