"""An administrator's deletion of an account runs its database work off the event loop (app/api/api_server.py,
delete_user, through _in_a_worker_thread), offline on a throwaway SQLite database.

The database's cascade and the ids it empties take time in proportion to the account's rows: an account with
100,000 key wraps, keys and reports took about 30 seconds on PostgreSQL, and on the event loop every other request
(a health check too) waited that long. Here the deletion's flush is made slow, and another task on the same loop
must keep running while it lasts; the flush runs in another thread than the loop's, and the account is gone after.
"""
import asyncio
import inspect
import threading
import time

import pytest
from sqlalchemy import event

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as S  # noqa: E402
from app.core import models as m  # noqa: E402
from _async_run import run_coroutine  # noqa: E402

pytestmark = pytest.mark.unit

DELETE_USER = inspect.unwrap(S.delete_user)
SLOW_FLUSH = 0.4


@pytest.fixture
def db():
    from _kept_db import kept_database
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


def _user(db, name, role=m.RoleEnum.USER):
    u = m.User(username=name, email=f"{name}@example.test", password_hash="x", role=role, is_active=True,
               is_locked=False)
    db.add(u)
    db.commit()
    return u


def test_the_deletion_waits_for_the_database_in_a_worker_thread_and_the_loop_answers_others(db, monkeypatch):
    """Mutation: the deletion's work called on the loop (``_delete_the_account()`` in place of the worker thread):
    caught (the flush runs on the loop's thread, and no tick of the other task falls within it)."""
    monkeypatch.setattr(S, "get_client_ip", lambda request: "10.0.0.9")
    root, cy = _user(db, "root", m.RoleEnum.ADMIN), _user(db, "cy")
    cy_id = cy.id
    flushes = []

    def slow(session, flush_context, instances):
        if any(isinstance(o, m.User) and o.id == cy_id for o in session.deleted):
            began = time.monotonic()
            time.sleep(SLOW_FLUSH)          # the cascade of a large account, as the database takes it
            flushes.append((threading.get_ident(), began, time.monotonic()))
    event.listen(db, "before_flush", slow)

    async def deletion_beside_another_task():
        ticks, done = [], asyncio.Event()

        async def other_request():
            while not done.is_set():
                ticks.append(time.monotonic())
                await asyncio.sleep(0.01)
        other = asyncio.create_task(other_request())
        await asyncio.sleep(0)
        try:
            answer = await DELETE_USER(user_id=cy_id, current_user=root, db=db, request=None)
        finally:
            done.set()
            await other
        return threading.get_ident(), ticks, answer

    try:
        loop_thread, ticks, answer = run_coroutine(deletion_beside_another_task())
    finally:
        event.remove(db, "before_flush", slow)
    assert answer == {"message": "User cy deleted successfully"}
    db.expire_all()
    assert db.get(m.User, cy_id) is None, "the account is gone"
    assert len(flushes) == 1, flushes
    thread, began, ended = flushes[0]
    assert thread != loop_thread, "the deletion's flush ran on the event loop's thread"
    during = [t for t in ticks if began < t < ended]
    assert len(during) >= 5, ("the other task did not run while the deletion waited", len(during), SLOW_FLUSH)
