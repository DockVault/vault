"""A case's export that somebody takes slowly, on a real PostgreSQL in a throwaway container (docker): the route itself,
asked over ASGI, with files, a conversation and a calendar with its notes (app/api/compliance_router.py,
fetch_case_export). While the archive waits for its reader, the vault has no connection in use and no transaction open,
so somebody else is answered though there is only one connection, and the database, which ends a transaction that stands
open for too long, finds none. The archive is the same to the byte as one that was taken at once.

tests/test_case_export.py and the two beside it cover what is in an archive.
"""
# ruff: noqa: F811 -- the fixtures are imported by name and used as parameters
import asyncio
import hashlib
import json
from types import SimpleNamespace

import pytest
from fastapi import Depends, FastAPI, Request
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from test_calendar_pg import engine  # noqa: F401
from test_case_calendar_read import _answer, _event
from test_case_calendar_read_pg import db, installed  # noqa: F401
from test_case_chats import _chats, _say, _talk
from test_case_events import _calendars
from test_case_export import (  # noqa: F401 -- the fixtures are used by name
    _archive, _case, _file, _manifest, _vaults, codes, people, quiet, session, settings, storage)
from test_case_export_chats import cr

from app.core import case_access as ca
from app.core import case_export as ce
from app.core import kept_chats, kept_tables
from app.core import models as m

pytestmark = [pytest.mark.unit, pytest.mark.docker]

NAME = "a vault with one connection"


@pytest.fixture(scope="module", autouse=True)
def kept(engine, installed):
    """What a hold keeps of files and of conversations: what a case shows is read from those tables too."""
    with engine.begin() as c:
        kept_tables.install(c)
        kept_chats.install(c)


@pytest.fixture
def narrow(engine):
    """The same database, for a vault that has one connection."""
    made = create_engine(engine.url, pool_size=1, max_overflow=0, pool_timeout=2,
                         connect_args={"application_name": NAME})
    yield made
    made.dispose()


@pytest.fixture
def case(db, people, storage, codes):
    """Two files, one of them long, a conversation and a calendar with a note on an event."""
    files = [_file(db, storage, people.v1, name="minutes.txt"),
             _file(db, storage, people.v1, name="long.bin", content=bytes(range(256)) * 12_000)]
    conv = _talk(db, people.olga, people.otto, title="Deal team")
    for n in range(40):
        _say(db, conv, people.olga, f"message {n}")
    for n in range(12):
        event = _event(db, people.otto, people.olga, title=f"Meeting {n}")
        _answer(db, event, people.olga, text=f"I will be late, {n}")
    scope = _vaults(people.v1) + _chats(people.olga) + _calendars(people.olga)
    return SimpleNamespace(id=_case(db, people, scope, can_export=True).id, files=files, conv=conv)


@pytest.fixture
def served(narrow, people):
    make, app = sessionmaker(bind=narrow, autoflush=False), FastAPI()
    app.include_router(cr.router)

    def a_session():
        with make() as its_own:
            yield its_own

    def who(request: Request, own=Depends(cr.get_db)):
        return own.query(m.User).filter_by(username=request.headers["x-who"]).one()
    app.dependency_overrides[cr.get_db] = a_session
    app.dependency_overrides[cr.get_current_user] = who
    return app


async def _asks(app, who, path, looks=None) -> tuple:
    """(the status, the body) of a GET. ``looks`` is awaited with the number of every part of the body, before the next
    is taken."""
    said, whole, asked = [], [], [{"type": "http.request", "body": b"", "more_body": False}]

    async def receive():
        if asked:
            return asked.pop()
        await asyncio.sleep(3600)

    async def send(message):
        if message["type"] == "http.response.start":
            said.append(message["status"])
            return
        whole.append(message.get("body", b""))
        if looks is not None and message.get("more_body"):
            await looks(len(whole))
    await asyncio.wait_for(app({
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "http",
        "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
        "headers": [(b"host", b"localhost"), (b"authorization", b"Bearer a-token"), (b"x-who", who.encode())],
        "client": ("192.0.2.9", 5000), "server": ("localhost", 8000), "state": {}}, receive, send), 120)
    return said[0], b"".join(whole)


def _prepared(db, people, case) -> str:
    body = cr.ExportRequest(all=True, all_chats=True, all_calendars=True)
    prepared = cr.prepare_case_export(case.id, body, SimpleNamespace(headers={"authorization": "Bearer a-token"}),
                                      x_case_unlock=None, current_user=people.uma, db=db)
    assert (prepared["files"], prepared["chats"], prepared["calendars"]) == (2, 1, 1)
    db.commit()
    return prepared["export_id"]


def test_an_export_taken_slowly_holds_no_transaction_and_no_connection(db, engine, narrow, served, people, case,
                                                                       monkeypatch):
    """Mutation: the request's transaction left as it is when the archive goes out: caught (a connection in use, idle in
    a transaction, and nobody else is answered)."""
    now = ca.utcnow()
    monkeypatch.setattr(ca, "utcnow", lambda: now)              # what an archive says of when it was made
    export = _prepared(db, people, case)
    path = f"/compliance/cases/{case.id}/exports/{export}"
    waited, seen, ended = [], [], []

    def states():
        with engine.connect() as look:
            return [state for (state,) in look.execute(text(
                "SELECT state FROM pg_stat_activity WHERE application_name = :name"), {"name": NAME})]

    def the_ten_minutes_are_over():
        """What the database does with the vault's transactions that stand open for as long as the setup files let them
        (idle_in_transaction_session_timeout): it ends their sessions. Says how many it found."""
        with engine.begin() as ends:
            return len(ends.execute(text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE "
                                         "application_name = :name AND state LIKE 'idle in transaction%'"),
                                    {"name": NAME}).all())

    async def slowly(part):
        seen.append((narrow.pool.checkedout(), [s for s in states() if s != "idle"]))
        if part in (1, 5):
            status, listed = await _asks(served, "ada", "/compliance/cases")
            waited.append((status, [c["id"] for c in json.loads(listed)["cases"]] if status == 200 else listed))
            ended.append(the_ten_minutes_are_over())

    status, at_once = run_coroutine(_asks(served, "uma", path))
    assert status == 200
    with engine.begin() as on:                  # the same export, once more: it is fetched once
        on.execute(text("UPDATE compliance_exports SET fetched_at = NULL, completed_at = NULL, status = 'ready'"
                        " WHERE id = :id"), {"id": export})
    status, taken = run_coroutine(_asks(served, "uma", path, slowly))
    assert status == 200 and len(seen) > 10
    assert set(map(str, seen)) == {str((0, []))}
    assert waited == [(200, [str(case.id)])] * 2 and ended == [0, 0]
    assert taken == at_once

    archive = _archive(taken)
    listed = _manifest(archive)
    sums = dict(reversed(line.split("  ", 1)) for line in archive.read("SHA256SUMS").decode().splitlines())
    assert {f.checksum_sha256 for f in case.files} <= set(sums.values())
    assert all(hashlib.sha256(archive.read(name)).hexdigest() == said for name, said in sums.items())
    assert listed["chats"][0]["messages"] == 40
    (told,) = [json.loads(archive.read(n)) for n in archive.namelist()
               if n.startswith("calendars/") and n.endswith(".json")]
    assert "I will be late, 11" in json.dumps(told) and len(told["events"]) == 12
    with engine.connect() as look:              # and its end is on record
        assert look.execute(text("SELECT completed_at IS NOT NULL FROM compliance_exports WHERE id = :id"),
                            {"id": export}).scalar() is True


def test_the_archive_is_the_one_made_of_the_same_entries(db, served, people, case, monkeypatch):
    """What the route sends is what ExportStream makes of what was claimed, read in sessions of its own."""
    made = []
    real = ce.ExportStream.__next__

    def kept(self):
        piece = real(self)
        made.append(bytes(piece))
        return piece
    monkeypatch.setattr(ce.ExportStream, "__next__", kept)
    export = _prepared(db, people, case)
    status, taken = run_coroutine(_asks(served, "uma", f"/compliance/cases/{case.id}/exports/{export}"))
    assert status == 200 and taken == b"".join(made) and len(made) > 5
