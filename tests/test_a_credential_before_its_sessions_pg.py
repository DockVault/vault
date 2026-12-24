"""A temporary credential's row is taken before the rows of its sessions, on a real PostgreSQL in a throwaway container
(docker; app/core/temp_cred_slot.py before_their_sessions). A sign-out wrote the session, then freed the credential's
slot; a deletion held the credential, then wrote the session: each waited for the other and the database ended one of
them, a 500. Each pair is forced: both wait for the credential, in the order named. Mutation: without the line in
_end_the_session_of the sign-out fails, without the one in _account_lost_standing the deletion of the account does."""
import asyncio
import contextlib
import threading
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import text

from _async_run import run_coroutine
from test_done_twice_at_once_pg import _asked, _credential
from test_two_at_once_pg import _person, engine, sessions  # noqa: F401
from app.api import api_server as api, user_management_api
from app.core import lock_wait, models as m
from app.core.session_hash_utils import hash_session_token
from app.core.temp_cred_slot import before_their_sessions, release_for_session

pytestmark = [pytest.mark.unit, pytest.mark.docker]


async def _until(engine, waiting):                                                           # noqa: F811
    for _ in range(500):
        with engine.connect() as on:
            now = on.execute(text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'")).scalar()
            if now == waiting:
                return
        await asyncio.sleep(0.01)
    raise AssertionError(f"not {waiting} wait")


@pytest.mark.parametrize("first", ["the change", "the end"])
@pytest.mark.parametrize("end", ["a sign-out", "a connection closed"])
@pytest.mark.parametrize("change", ["deleted by name", "deleted by id", "deactivated", "its account deleted"])
def test_neither_waits_for_the_other(sessions, engine, monkeypatch, change, end, first):      # noqa: F811
    monkeypatch.setattr(api, "_withdraw_requests_of", lambda *a, **k: [])
    monkeypatch.setattr(api, "_report_keys_added_by", lambda *a, **k: [])
    admin, owner = _person(sessions, m.RoleEnum.ADMIN), _person(sessions)
    token = str(uuid.uuid4())
    with sessions() as db:
        credential = _credential(db, owner)
        db.flush()
        signed_in = uuid.uuid4()
        db.add(m.ActiveSession(id=signed_in, user_id=owner, temp_credential_id=credential,
                               session_token=hash_session_token(token), is_active=True, revoked=False,
                               ip_address="192.0.2.1", expires_at=datetime.utcnow() + timedelta(days=1)))
        db.commit()

    async def delete_the_account(db):
        user = db.get(m.User, owner)
        api._account_lost_standing(db, user, actor=db.get(m.User, admin), because="deleted")
        db.delete(user)
        db.commit()
    by_id = user_management_api.delete_temp_credential_by_id
    changes = {"deleted by name": _asked(api.delete_temp_credential, admin, temp_username=str(credential)),
               "deleted by id": _asked(by_id, admin, temp_cred_id=credential),
               "deactivated": _asked(api.deactivate_temp_credential, admin, temp_username=str(credential)),
               "its account deleted": delete_the_account}

    async def ends(db):
        if end == "a sign-out":
            api._end_the_session_of(db, db.get(m.ActiveSession, signed_in))
        else:
            release_for_session(db, m.TemporaryCredential, m.ActiveSession, token)
            db.commit()

    async def one(ask):
        with sessions() as db:
            await lock_wait.alone(ask(db))

    async def both():
        order = [changes[change], ends] if first == "the change" else [ends, changes[change]]
        with engine.connect() as holder:
            assert holder.execute(text(
                f"SELECT 1 FROM temporary_credentials WHERE id = '{credential}' FOR UPDATE")).all()
            tasks = []
            for ask in order:
                tasks.append(asyncio.create_task(one(ask)))
                await _until(engine, len(tasks))
            holder.rollback()
        return await asyncio.gather(*tasks, return_exceptions=True)
    said = run_coroutine(both())
    assert not [s for s in said if getattr(getattr(s, "orig", None), "pgcode", None)], said
    with sessions() as db:
        left = db.get(m.ActiveSession, signed_in)
        assert left is None or not left.is_active


@pytest.mark.parametrize("end", ["deactivated", "nothing"])
def test_the_sweep_takes_a_credential_before_its_sessions(sessions, engine, monkeypatch, end):       # noqa: F811
    """The sweep of ended sessions waits for a credential that another request changes, with none of the credential's
    sessions written: that request ends them next. Mutation: the line in cleanup_expired_sessions."""
    from app.core import database, one_at_a_time
    owner, sessions_of = _person(sessions), []
    with sessions() as db:
        credential = _credential(db, owner)
        db.flush()
        for whose in (credential, None):
            db.add(m.ActiveSession(id=(one := uuid.uuid4()), user_id=owner, temp_credential_id=whose, is_active=True,
                                   session_token=str(one), revoked=False, ip_address="192.0.2.1",
                                   last_activity=datetime.utcnow() - timedelta(hours=5),
                                   expires_at=datetime.utcnow() + timedelta(days=1)))
            sessions_of.append(one)
        db.commit()

    class OnePass:
        """asyncio, for a task that sleeps before each pass: the second sleep ends it."""
        slept = 0

        def __getattr__(self, name):
            return getattr(asyncio, name)

        async def sleep(self, _seconds):
            self.slept += 1
            if self.slept > 1:
                raise asyncio.CancelledError()
    monkeypatch.setattr(database, "get_db_context", sessions)
    monkeypatch.setattr(one_at_a_time, "turn", lambda *a, **k: contextlib.nullcontext(True))
    monkeypatch.setattr(api, "asyncio", OnePass())

    def sweep():
        with contextlib.suppress(asyncio.CancelledError):
            run_coroutine(api.cleanup_expired_sessions())
    with engine.connect() as holder:
        holder.execute(text(f"SELECT 1 FROM temporary_credentials WHERE id = '{credential}' FOR UPDATE"))
        sweeping = threading.Thread(target=sweep)
        sweeping.start()
        run_coroutine(_until(engine, 1))
        # Its next step. With the session written by the sweep, each waits for the other and the database ends one.
        holder.execute(text(f"UPDATE active_sessions SET is_active = false WHERE temp_credential_id = '{credential}'"
                            if end == "deactivated" else "SELECT 1"))
        holder.commit()
        sweeping.join(20)
    assert not sweeping.is_alive()
    with sessions() as db:
        assert [db.get(m.ActiveSession, one).is_active for one in sessions_of] == [False, False]


def test_a_credentials_own_sign_in_does_not_wait_for_it(sessions):                                  # noqa: F811
    """Its key is left free: a session of it, and whatever else names it, is written meanwhile. Mutation: the lock
    taken with the key."""
    owner = _person(sessions)
    with sessions() as db:
        credential = _credential(db, owner)
        db.commit()
    with sessions() as holder, sessions() as db:
        before_their_sessions(holder, m.TemporaryCredential, {credential, None})
        db.execute(text("SET LOCAL lock_timeout = '1s'"))
        db.add(m.ActiveSession(id=(one := uuid.uuid4()), user_id=owner, temp_credential_id=credential, is_active=True,
                               session_token=str(one), revoked=False, ip_address="192.0.2.1",
                               expires_at=datetime.utcnow() + timedelta(days=1)))
        db.commit()
