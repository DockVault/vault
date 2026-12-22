"""Two tabs that keep what a person has seen of What's new at the same moment, on a real PostgreSQL in a throwaway
container (docker; app/api/whats_new_router.py): the later version stays, whichever of them writes first, also when
neither finds a row and both make it. And a row that somebody else holds is not waited for without end. The rest is
offline (tests/test_whats_new.py).

Each tab is a thread and a connection of its own; the first is held at the worst moment, its write done and not yet
committed.
"""
import re
import secrets

import pytest
from sqlalchemy import create_engine

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_vault_groups_pg import _Side, _person, _waits, pg_url  # noqa: E402,F401
from app.api import managed_settings_router as managed, whats_new_router as routes  # noqa: E402
from app.core import data_requirements, models as m, whats_new  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

A_ROW_WRITTEN = re.compile(r"\s*(INSERT INTO|UPDATE)\s+user_preferences\b", re.I)
A_ROW_ASKED_FOR = re.compile(r"\s*SELECT\b.*\buser_preferences\b.*FOR UPDATE", re.I | re.S)
QUERY_CANCELED = "57014"


@pytest.fixture
def one(pg_url, monkeypatch):  # noqa: F811
    monkeypatch.setattr(data_requirements, "running_version", lambda: "0.41.0")
    made = type("One", (), {})()
    made.url, made.engine = pg_url, create_engine(pg_url)
    with made.engine.begin() as c:
        made.ann = _person(c, "ann-" + secrets.token_hex(3))
    yield made
    made.engine.dispose()


def _keep(one, **what):
    return lambda db: routes.keep_whats_new(routes.WhatsNewSeen(**what), current_user=db.get(m.User, one.ann), db=db)


@pytest.mark.parametrize("row", [{"theme": "dark"}, None], ids=["a row", "no row yet"])
@pytest.mark.parametrize("first, second", [("0.41.0", "0.40.0"), ("0.40.0", "0.41.0")])
def test_two_tabs_at_once_end_at_the_later_version(one, row, first, second):
    """Mutation: the row read without its lock: the second tab writes what it read before the first one's change, and
    the older version, or a lost dismissal, stays."""
    kept = m.UserPreference.__table__
    if row is not None:
        with one.engine.begin() as c:
            c.execute(kept.insert().values(user_id=one.ann, preferences=row))
    a = _Side(one.url, _keep(one, seen=first, dismissed=first), hold=A_ROW_WRITTEN)
    a.start()
    assert a.held.wait(30), a.outcome
    b = _Side(one.url, _keep(one, seen=second))
    b.start()
    try:
        assert _waits(one, b), ("the second tab did not wait for the first", b.outcome)
    finally:
        done = a.ended()
    assert done == ("ok", {"seen": first, "dismissed": first})
    assert b.ended() == ("ok", {"seen": "0.41.0", "dismissed": first})
    with one.engine.connect() as c:
        assert c.execute(kept.select().with_only_columns(kept.c.preferences)
                         .where(kept.c.user_id == one.ann)).scalar() == {
            **(row or {}), whats_new.SEEN: "0.41.0", whats_new.DISMISSED: first}


@pytest.mark.parametrize("made", ["before", "meanwhile"])
def test_a_row_somebody_else_holds_is_waited_for_no_longer_than_the_limit(one, monkeypatch, made):
    """Also in the second try, after another request made the row first: its transaction is a new one, with no limit
    but its own. Mutation: either of the two calls taken out, and the request waits as long as the row is held."""
    monkeypatch.setattr(routes, "limit_statements", lambda db: managed.limit_statements(db, 500))
    kept = m.UserPreference.__table__

    def make():
        with one.engine.begin() as c:
            c.execute(kept.insert().values(user_id=one.ann, preferences={"theme": "dark"}))
    side = _Side(one.url, _keep(one, seen="0.41.0"), hold=A_ROW_ASKED_FOR if made == "meanwhile" else None)
    if made == "meanwhile":
        side.start()
        assert side.held.wait(30), side.outcome     # it found none and is about to make one
    make()
    with one.engine.begin() as c:
        c.execute(kept.select().where(kept.c.user_id == one.ann).with_for_update())
        if made == "before":
            side.start()
        assert side.ended() == ("failed", "OperationalError", QUERY_CANCELED)
        assert c.execute(kept.select().with_only_columns(kept.c.preferences)
                         .where(kept.c.user_id == one.ann)).scalar() == {"theme": "dark"}
