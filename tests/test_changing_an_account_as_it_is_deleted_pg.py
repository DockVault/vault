"""A change of an account's extras (PATCH /users/{id}) at the moment an administrator deletes the account, on a real
PostgreSQL in a throwaway container (docker; app/api/api_server.py update_user and delete_user).

Both take two turns of the account: the person's at the vaults they own (app/core/account_limits.py take_vault_turn),
then the account's at its sessions (_sessions_turn), each held to the commit. Taken in one order by both, the second
request waits for the first and is then answered: the change made and the account deleted after it, or the account
deleted and the change answered 404. Taken in two orders, each would hold what the other waits for, and the database
would end one of the two (40P01, deadlock detected).

A second deletion of the account meets the first in the same way, and finds no account either. A key of a vault that is
given to the account as its deletion starts is seen before the account goes.

Each side runs in a thread with a connection of its own, held where it has its first turns until the other waits.
"""
import time
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from _async_run import run_coroutine
from test_deleting_an_account_as_its_main_vault_is_made_pg import (  # noqa: F401
    NOTHING, _deletion, _Gate, _left, _Side, pg_url, two)
from app.api import api_server as api
from app.api import ecc_router
from app.core import account_limits, sign_in_lockout
from app.core import models as m

pytestmark = [pytest.mark.unit, pytest.mark.docker]


def _change(two, **fields):
    update_user = api.update_user
    while hasattr(update_user, "__wrapped__"):
        update_user = update_user.__wrapped__

    def step(db):
        answer = run_coroutine(update_user(user_id=two.cy, user_update=api.UserUpdate(**fields),
                                           current_user=db.get(m.User, two.root), db=db, request=None))
        return answer.zero_knowledge_entitled
    return _Side(two.url, step)


def _waits_for_a_turn(url, side, timeout=20) -> bool:
    """True once a transaction waits for one of the two turns; False when ``side`` ended first, or none came."""
    engine = create_engine(url)
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and side.is_alive():
            with engine.connect() as c:
                if c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND "
                                  "classid IN (:v, :s)"), {"v": account_limits.VAULTS_LOCK,
                                                           "s": sign_in_lockout._SESSIONS_TURN_LOCK_CLASS}).scalar():
                    return True
            time.sleep(0.05)
        return False
    finally:
        engine.dispose()


def _run(two, first, gate, second):
    first.start()
    assert gate.reached.wait(60), first.outcome
    second.start()
    waited = _waits_for_a_turn(two.url, second)
    gate.open.set()
    first.join(60)
    second.join(60)
    assert waited, (first.outcome, second.outcome)


def test_a_change_under_way_is_made_and_the_deletion_follows_it(two, monkeypatch):
    """Mutation: the vault turn taken where the extras are written, after the sessions turn: a deadlock, caught."""
    gate, turn = _Gate(), api._sessions_turn
    changing, deleting = _change(two, zero_knowledge_entitled=False), _deletion(two, "administrator")

    def held(db, user_id):
        turn(db, user_id)
        gate()                              # holds the first that comes: the change, as the deletion starts after it
    monkeypatch.setattr(api, "_sessions_turn", held)
    _run(two, changing, gate, deleting)
    assert changing.outcome == ("ok", False), (changing.outcome, deleting.outcome)
    assert deleting.outcome[0] == "ok", (deleting.outcome, changing.outcome)
    assert _left(two) == NOTHING


def test_a_change_that_waited_for_the_deletion_finds_no_account(two, monkeypatch):
    """Mutations: the same one: a deadlock; the account not looked for again in the turn: the change answers 500."""
    gate, rotations = _Gate(), ecc_router.record_rotations_owed_by
    monkeypatch.setattr(ecc_router, "record_rotations_owed_by", lambda db, uid: (gate(), rotations(db, uid))[1])
    changing, deleting = _change(two, zero_knowledge_entitled=False), _deletion(two, "administrator")
    _run(two, deleting, gate, changing)
    assert deleting.outcome[0] == "ok", (deleting.outcome, changing.outcome)
    assert changing.outcome == (404, "User not found"), (changing.outcome, deleting.outcome)
    assert _left(two) == NOTHING


def test_a_change_of_no_extra_that_waited_for_the_deletion_finds_no_account(two, monkeypatch):
    """It takes the account's turn at its sessions alone. Mutation: the account not looked for again: 500."""
    gate, lose = _Gate(), api._account_lost_standing
    monkeypatch.setattr(api, "_account_lost_standing", lambda *a, **k: (gate(), lose(*a, **k))[1])
    changing, deleting = _change(two, vault_limit=3), _deletion(two, "administrator")
    _run(two, deleting, gate, changing)
    assert deleting.outcome[0] == "ok", (deleting.outcome, changing.outcome)
    assert changing.outcome == (404, "User not found"), (changing.outcome, deleting.outcome)
    assert _left(two) == NOTHING


@pytest.mark.parametrize("first", ["administrator", "host"])
def test_a_second_deletion_that_waited_for_the_first_finds_no_account(two, monkeypatch, first):
    """Mutation: the account not looked for again in the turn: both answer that they deleted it, and the audit log
    holds two rows of one deletion."""
    gate, rotations = _Gate(), ecc_router.record_rotations_owed_by
    monkeypatch.setattr(ecc_router, "record_rotations_owed_by", lambda db, uid: (gate(), rotations(db, uid))[1])
    deleting, again = _deletion(two, first), _deletion(two, "administrator")
    _run(two, deleting, gate, again)
    assert deleting.outcome[0] == "ok", (deleting.outcome, again.outcome)
    assert again.outcome == (404, "User not found"), (again.outcome, deleting.outcome)
    assert _left(two) == NOTHING
    with two.engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM audit_logs WHERE action = 'user_deleted' AND resource_id = :i"),
                         {"i": str(two.cy)}).scalar() == 1


@pytest.mark.parametrize("who", ["administrator", "host"])
@pytest.mark.parametrize("team", [False, True], ids=["direct", "team"])
def test_a_vaults_key_given_as_the_deletion_starts_is_not_forgotten(two, monkeypatch, who, team):
    """The deletion had looked which vaults owe a rotation, and went on without this one: nothing told its owner that
    somebody who had its key is gone. Mutation: not asked again before the account's row goes."""
    vault, algorithm = uuid.uuid4(), sorted(ecc_router.TEAMPRIV_ALGOS if team else ecc_router.DIRECT_DEK_ALGOS)[0]
    owed = f"SELECT rotation_owed_epoch FROM vaults WHERE id = '{vault}'"
    with Session(two.engine) as db:
        db.add(m.Vault(id=vault, name="v", owner_id=two.root, type="zero_knowledge", dek_version=2,
                       team_key_version=3, key_wrapping_mode="hierarchical" if team else "direct"))
        db.commit()
    rotations, came = ecc_router.record_rotations_owed_by, []

    def and_then_a_key(db, uid):
        marked = rotations(db, uid)
        if not came:
            came.append(marked)
            with Session(two.engine) as other:
                other.add(m.VaultMemberKey(vault_id=vault, user_id=uid, encrypted_dek="x", ephemeral_public_key="x",
                                           wrapping_algorithm=algorithm, key_version=3 if team else 2))
                other.commit()
        return marked
    monkeypatch.setattr(ecc_router, "record_rotations_owed_by", and_then_a_key)
    said = []
    for _ in range(2):
        deleting = _deletion(two, who)
        deleting.start()
        deleting.join(60)
        said.append(deleting.outcome)
        with two.engine.connect() as c:
            said.append(c.execute(text(owed)).scalar())
    assert came == [[]] and said[1:] == [None, ("ok", said[2][1]), 3 if team else 2], said
    if who == "administrator":
        assert said[0][0] == 503, said
    else:                                       # which the host's command answers as busy (app/core/host_operator.py)
        assert said[0][1].startswith("StaleDataError"), said
    assert _left(two) == NOTHING
