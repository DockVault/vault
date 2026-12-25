"""The Activity page's Events list, with a filter that few events match, on a real PostgreSQL in a throwaway container
(docker): app/services/activity_events.py few_found and page_of_few.

A page was found by walking the events from the newest until it was full. When fewer match than fill it, that is the
whole table, row by row through the index on the time, after the count had been through it already. The plans are read
here, never a time: how many rows of audit_logs all of a request's statements took up. Every way to read the list must
answer as the walk does.
"""
import pytest
from sqlalchemy import event, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chat_references_pg import server, world  # noqa: E402,F401
from test_host_accounts import _person  # noqa: E402
from test_unread_reads_what_is_new_pg import _taken_up  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.services import activity_events as ev  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

#: The events, and every which one of them names the folder that is searched for. Three events share each instant.
EVENTS, EVERY = 30_000, 200
RARE = EVENTS // EVERY


@pytest.fixture
def log(world):  # noqa: F811
    w = world
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    with w.engine.begin() as c:
        c.execute(text("INSERT INTO audit_logs (id, username, action, resource_type, status, timestamp, ip_address, "
                       "details) SELECT gen_random_uuid(), 'ada', 'file_download', 'file', 'success', "
                       "timestamp '2026-01-01' + (n / 3) * interval '1 minute', "
                       "CASE WHEN n % :every = 0 THEN '192.0.2.7' ELSE '198.51.100.' || n % 200 END, "
                       "json_build_object('folder', CASE WHEN n % :every < 1 THEN 'quarterly' ELSE 'other' END) "
                       "FROM generate_series(1, :n) n"), {"n": EVENTS, "every": EVERY})
    with w.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.execute(text("VACUUM ANALYZE audit_logs"))
    return w


def _asked(w, page=None, cursor=None, size=100, **filters):
    """The answer of the list, and how many rows of audit_logs its statements took up."""
    asked = []

    def note(_conn, _cursor, sql, args, *_):
        if "FROM audit_logs" in sql and sql.startswith("SELECT"):
            asked.append((sql, args))
    with w.factory() as db:
        root = db.get(m.User, w.root)
        event.listen(w.engine, "before_cursor_execute", note)
        try:
            out = api._activity_events_page(db, m.AuditLog, None, root, db, [], None, 0, cursor, page, False, size,
                                            filters)
        finally:
            event.remove(w.engine, "before_cursor_execute", note)
        read = sum(_taken_up(db.connection().exec_driver_sql("EXPLAIN (ANALYZE, FORMAT JSON) " + sql, args).scalar()
                             [0]["Plan"], "audit_logs") for sql, args in asked)
    return out, read


@pytest.mark.parametrize("filters", [{"text": "quarterly"}, {"ip": "192.0.2.7"}], ids=["text", "address"])
def test_the_count_and_the_page_are_one_read_of_the_table(log, filters):
    out, read = _asked(log, page=1, size=200, **filters)
    assert out["total"] == len(out["events"]) == RARE
    assert read <= EVENTS + 3 * RARE, read


@pytest.mark.parametrize("filters", [{"text": "quarterly"}, {"ip": "192.0.2.7"}, {"text": "nothing says this"},
                                     {"actions": ["file_download"], "text": "quarterly"}])
def test_every_way_to_read_the_list_answers_as_the_walk_does(log, monkeypatch, filters):
    def all_ways():
        ways, cursor = [], None
        for page in (1, 2, 3, 4, 5, 9):
            ways.append(_asked(log, page=page, size=40, **filters)[0])
        while True:
            out = _asked(log, cursor=cursor, size=40, **filters)[0]
            ways.append(out)
            ways.append(_asked(log, page=2, cursor=cursor, size=40, **filters)[0])
            cursor = out["next_cursor"]
            if cursor is None:
                return ways
    few = all_ways()
    monkeypatch.setattr(ev, "few_found", lambda *a: None)
    assert few == all_ways()


def test_where_many_match_the_page_is_walked_to(log, monkeypatch):
    monkeypatch.setattr(ev, "FEW", RARE - 1)
    with log.factory() as db:
        q = ev.build_events_query(db.query(m.AuditLog), m.AuditLog, text="quarterly")
        assert ev.few_found(q, m.AuditLog, {"text": "quarterly"}) is None
        assert ev.few_found(q, m.AuditLog, {"text": None, "start": 1, "hidden_cases": object()}) is None
    out, _read = _asked(log, page=2, size=100, text="quarterly")
    assert (out["total"], len(out["events"]), out["next_cursor"]) == (RARE, RARE - 100, None)
