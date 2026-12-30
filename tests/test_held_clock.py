"""tests/_held_clock.py holds the time of a column that fills itself with it, and lets it go again when the test ends,
whether or not a row was written before. Offline."""
from datetime import datetime, timedelta

import pytest
from sqlalchemy import Column, DateTime, Integer, create_engine
from sqlalchemy.orm import Session, declarative_base

from _held_clock import hold

pytestmark = pytest.mark.unit

NOW = datetime(2026, 12, 21, 12)


@pytest.fixture
def written():
    """Writes a row of a table made for this test, and says what its column was filled with."""
    base = declarative_base()

    class Row(base):
        __tablename__ = "rows"
        id = Column(Integer, primary_key=True)
        at = Column(DateTime, default=datetime.utcnow)

    engine = create_engine("sqlite://")
    base.metadata.create_all(engine)

    def write():
        with Session(engine) as db:
            row = Row()
            db.add(row)
            db.commit()
            return row.at
    write.column = Row.at
    yield write
    engine.dispose()


@pytest.mark.parametrize("before", [False, True], ids=["the first row", "a row before"])
def test_a_column_is_held_and_let_go(written, before):
    """Mutation: only the column's default changed: caught both ways."""
    if before:
        assert written() > NOW + timedelta(days=1)
    with pytest.MonkeyPatch.context() as held:
        hold(held, NOW, written.column)
        assert [written(), written()] == [NOW, NOW + timedelta(microseconds=1)]
    assert abs(written() - datetime.utcnow()) < timedelta(minutes=5)
