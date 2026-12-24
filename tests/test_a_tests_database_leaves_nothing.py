"""A unit test's database is out of memory when the test has ended (conftest.py, forget_the_tests_databases). Two
libraries keep it otherwise: SQLAlchemy with the statements it compiled to save a model's object, FastAPI with the
dependency a test puts in the place of the app's."""
import gc
import uuid
import weakref

import pytest
import sqlalchemy as sa
from fastapi import Depends, FastAPI
from sqlalchemy.orm import Session

from _async_run import run_coroutine
from app.core import models as m
from conftest import forget_the_tests_databases

pytestmark = pytest.mark.unit

_GONE = []


def _saved_through_a_model() -> weakref.ref:
    engine = sa.create_engine("sqlite://")
    m.SystemSetting.__table__.create(engine)
    with Session(engine) as session:
        session.add(m.SystemSetting(key=uuid.uuid4().hex, value="1"))
        session.commit()
    engine.dispose()
    return weakref.ref(engine.dialect)


def _handed_out_by_a_dependency() -> weakref.ref:
    engine = sa.create_engine("sqlite://")

    async def one():      # not in a thread, which would hold it a moment longer
        with engine.connect() as connection:
            return connection.scalar(sa.text("SELECT 1"))
    app = FastAPI()

    @app.get("/one")
    def read(value=Depends(lambda: None)):
        return value
    app.dependency_overrides[app.routes[-1].dependant.dependencies[0].call] = one
    sent = []

    async def ask():
        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)
        await app({"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET",
                   "scheme": "http", "path": "/one", "raw_path": b"/one", "query_string": b"", "root_path": "",
                   "headers": [], "client": ("127.0.0.1", 1), "server": ("localhost", 80)}, receive, send)
        engine.dispose()      # in the thread that opened its connection
    run_coroutine(ask())
    assert (sent[0]["status"], sent[1]["body"]) == (200, b"1")
    return weakref.ref(engine)


WAYS = pytest.mark.parametrize("used", [_saved_through_a_model, _handed_out_by_a_dependency])


@WAYS
def test_what_a_library_keeps_of_a_database_goes_when_it_is_told_to(used):
    database = used()
    gc.collect()
    # What the hook is for. When this fails, the library no longer keeps it, and its part of the hook can go.
    assert database() is not None
    forget_the_tests_databases()
    gc.collect()
    assert database() is None
    assert used()() is not None      # and it works as before


def test_a_test_uses_two_databases_and_ends():
    _GONE.extend([_saved_through_a_model(), _handed_out_by_a_dependency()])


def test_and_the_next_one_finds_nothing_of_them():
    if not _GONE:
        pytest.skip("the test before this one ran in another worker")
    gc.collect()
    assert [database() for database in _GONE] == [None, None]
    _GONE.clear()
