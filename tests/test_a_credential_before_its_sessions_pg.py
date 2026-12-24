"""A temporary credential's row is taken before the rows of its sessions, on a real PostgreSQL in a throwaway container
(docker; app/core/temp_cred_slot.py before_their_sessions). A sign-out wrote the session, then freed the credential's
slot; a deletion held the credential, then wrote the session: each waited for the other and the database ended one of
them, a 500. Each pair is forced: both wait for the credential, in the order named. Mutation: without the line in
_end_the_session_of the sign-out fails, without the one in _account_lost_standing the deletion of the account does."""
import asyncio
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
from app.core.temp_cred_slot import release_for_session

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
