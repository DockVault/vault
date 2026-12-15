"""The changes a person's app makes in their browser (app/core/client_tasks.py), on a real PostgreSQL in a throwaway
container (docker): what SQLite cannot show.

  * two apps take one unit's lease at once: one gets it. The first has taken it and not yet committed; the second is
    seen waiting for the row's lock, then the first commits, and the second's compare-and-swap, which PostgreSQL
    checks again on the row as the first left it, changes nothing: it is refused. A lease read, judged free and then
    written by the row's id alone would give the lease to both. For a person's unit, and for a vault's, whose
    statement also compares the vault's team generation and key epoch;
  * a step on a vault that started on an older team generation or key epoch is refused by the same statement;
  * one row per unit of each scope: the three partial unique indexes, as PostgreSQL builds them;
  * a task's done check that fails in the database (an error, the statements' time limit) aborts only what it ran:
    a report of done is set aside as a failure and committed with its audit row, and the administrators' overview
    answers for the units after it. SQLite never aborts a transaction on an error, so offline a check that raises
    shows neither.

tests/test_client_tasks_api.py covers the rest offline.
"""
import dataclasses
import secrets
import shutil
import socket
import subprocess
import threading
import time
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import client_task_admin as cta  # noqa: E402
from app.core import client_tasks as ct  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-clienttasks-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)


@pytest.fixture(scope="module")
def pg_url():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=tasksdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/tasksdb"
    try:
        last = None
        for _ in range(45):
            try:
                engine = create_engine(url)
                with engine.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        m.Base.metadata.create_all(engine)
        engine.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.fixture
def db(pg_url):
    engine = create_engine(pg_url, pool_size=5)
    factory = sessionmaker(bind=engine)
    try:
        yield engine, factory
    finally:
        engine.dispose()


def _task(key, scope):
    return ct.ClientTask(key=key, version=1, trigger=ct.PRODUCT, mode=ct.BLOCKING, scope=scope, needs=(),
                         access_before_done=ct.OLD_WAY, steps=(ct.TaskStep("rewrap", ("PUT /test/rewrap",)),),
                         audit=(), derive_done=lambda db, user_id=None, vault_id=None: False)


TASKS = {ct.SCOPE_USER: _task("test.mine", ct.SCOPE_USER), ct.SCOPE_VAULT: _task("test.vault", ct.SCOPE_VAULT),
         ct.SCOPE_USER_IN_VAULT: _task("test.in-vault", ct.SCOPE_USER_IN_VAULT)}


@pytest.fixture(autouse=True)
def catalog(monkeypatch):
    monkeypatch.setattr(ct, "CATALOG", tuple(TASKS.values()))


def _people_and_vault(factory):
    with factory() as s:
        name = secrets.token_hex(4)
        user = m.User(id=uuid.uuid4(), username="p" + name, password_hash="x", role=m.RoleEnum.USER, is_active=True,
                      is_locked=False)
        s.add(user)
        s.flush()
        vault = m.Vault(id=uuid.uuid4(), owner_id=user.id, name="v" + name, type="standard", is_active=True,
                        size_limit=10 ** 9, total_size_bytes=0, file_count=0, team_key_version=1, dek_version=1)
        s.add(vault)
        s.commit()
        return user.id, vault.id


def _unit(factory, scope, user_id, vault_id):
    unit = {ct.SCOPE_USER: {"user_id": user_id}, ct.SCOPE_VAULT: {"vault_id": vault_id},
            ct.SCOPE_USER_IN_VAULT: {"user_id": user_id, "vault_id": vault_id}}[scope]
    with factory() as s:
        row = ct.start_unit(s, TASKS[scope], **unit)
        s.commit()
        return row.id


def _waiting_for_a_lock(engine, pid, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        with engine.connect() as c:
            if c.execute(text("SELECT 1 FROM pg_stat_activity WHERE pid = :pid AND wait_event_type = 'Lock'"),
                         {"pid": pid}).first():
                return True
        time.sleep(0.05)
    return False


@pytest.mark.parametrize("scope", [ct.SCOPE_USER, ct.SCOPE_VAULT])
def test_two_apps_taking_one_lease_at_once_give_it_to_one(db, scope):
    engine, factory = db
    user_id, vault_id = _people_and_vault(factory)
    pid = _unit(factory, scope, user_id, vault_id)
    generation = key_epoch = 1 if scope == ct.SCOPE_VAULT else None
    first = factory()
    second = factory()
    outcome = {}
    try:
        lease, _ = ct.take_lease(first, first.get(m.ClientTaskProgress, pid), generation=generation,
                                 key_epoch=key_epoch)
        second_pid = second.execute(text("SELECT pg_backend_pid()")).scalar()
        row = second.get(m.ClientTaskProgress, pid)

        def take():
            try:
                outcome["lease"] = ct.take_lease(second, row, generation=generation, key_epoch=key_epoch)[0]
                second.commit()
            except ct.Refused as refused:
                outcome["refused"] = refused.code
                second.rollback()
            except Exception as exc:  # noqa: BLE001
                outcome["error"] = repr(exc)
                second.rollback()

        runner = threading.Thread(target=take)
        runner.start()
        assert _waiting_for_a_lock(engine, second_pid), "the second app never waited for the first one's row lock"
        first.commit()
        runner.join(60)
        assert not runner.is_alive()
    finally:
        first.close()
        second.close()
    assert outcome == {"refused": "lease_held"}
    with factory() as s:
        assert s.get(m.ClientTaskProgress, pid).lease_holder == lease


def test_a_vault_step_on_an_older_generation_is_refused_by_the_same_statement(db):
    engine, factory = db
    user_id, vault_id = _people_and_vault(factory)
    pid = _unit(factory, ct.SCOPE_VAULT, user_id, vault_id)
    with factory() as s:
        lease, _ = ct.take_lease(s, s.get(m.ClientTaskProgress, pid), generation=1, key_epoch=1)
        s.commit()
    with engine.begin() as c:
        c.execute(text("UPDATE vaults SET team_key_version = 2 WHERE id = :id"), {"id": vault_id})
    with factory() as s:
        user = s.get(m.User, user_id)
        with pytest.raises(ct.Refused) as refused:
            ct.report(s, user, s.get(m.ClientTaskProgress, pid), lease=lease, state="running", items_done=1,
                      generation=1, key_epoch=1)
        assert (refused.value.code, refused.value.extra["generation"]) == ("generation_old", 2)
        s.rollback()
        with pytest.raises(ct.Refused) as refused:
            ct.take_lease(s, s.get(m.ClientTaskProgress, pid), lease=lease, generation=1, key_epoch=1)
        assert refused.value.code == "generation_old"
        s.rollback()
        assert ct.report(s, user, s.get(m.ClientTaskProgress, pid), lease=lease, state="running", items_done=1,
                         generation=2, key_epoch=1)["task"]["items_done"] == 1
        s.commit()
    # The data key re-keyed (a member removed): the same statement refuses the epoch the step began on.
    with engine.begin() as c:
        c.execute(text("UPDATE vaults SET dek_version = 2 WHERE id = :id"), {"id": vault_id})
    with factory() as s:
        user = s.get(m.User, user_id)
        with pytest.raises(ct.Refused) as refused:
            ct.report(s, user, s.get(m.ClientTaskProgress, pid), lease=lease, state="running", items_done=2,
                      generation=2, key_epoch=1)
        assert (refused.value.code, refused.value.extra["key_epoch"]) == ("generation_old", 2)
        s.rollback()
        assert ct.report(s, user, s.get(m.ClientTaskProgress, pid), lease=lease, state="running", items_done=2,
                         generation=2, key_epoch=2)["task"]["items_done"] == 2


def test_one_row_per_unit_of_each_scope(db):
    engine, factory = db
    user_id, vault_id = _people_and_vault(factory)
    with engine.connect() as c:
        defs = dict(c.execute(text("SELECT indexname, indexdef FROM pg_indexes "
                                   "WHERE tablename = 'client_task_progress'")).all())
    for name in ("uq_client_task_progress_user", "uq_client_task_progress_vault",
                 "uq_client_task_progress_user_in_vault"):
        assert defs[name].startswith("CREATE UNIQUE INDEX") and " WHERE " in defs[name], name
    units = ({"user_id": user_id}, {"vault_id": vault_id}, {"user_id": user_id, "vault_id": vault_id})
    for unit in units:
        with factory() as s:
            s.add(m.ClientTaskProgress(task_key="test.any", task_version=1, **unit))
            s.commit()
    for unit in units:
        with factory() as s:
            s.add(m.ClientTaskProgress(task_key="test.any", task_version=1, **unit))
            with pytest.raises(IntegrityError):
                s.commit()
    with factory() as s:
        s.add(m.ClientTaskProgress(task_key="test.any", task_version=2, user_id=user_id))
        s.commit()
        assert s.query(m.ClientTaskProgress).filter(m.ClientTaskProgress.task_key == "test.any").count() == 4


def _fails_in_the_database(db, user_id=None, vault_id=None):
    db.execute(text("SELECT 1/0"))
    return True


def _done_in_the_database(db, user_id=None, vault_id=None):
    return bool(db.execute(text("SELECT true")).scalar())


def test_a_done_check_that_fails_in_the_database_is_set_aside_and_committed(db, monkeypatch):
    """The report's compare-and-swap is written first; the check then fails in the database. Its failure is undone
    alone, so the report answers as a set-aside "done" (done.check-failed), and the row and its audit row commit."""
    engine, factory = db
    broken = dataclasses.replace(TASKS[ct.SCOPE_USER], key="test.broken", derive_done=_fails_in_the_database)
    monkeypatch.setattr(ct, "CATALOG", (broken,))
    user_id, _vault_id = _people_and_vault(factory)
    with factory() as s:
        pid = ct.start_unit(s, broken, user_id=user_id).id
        s.commit()
    with factory() as s:
        lease, _ = ct.take_lease(s, s.get(m.ClientTaskProgress, pid))
        s.commit()
    with factory() as s:
        answer = ct.report(s, s.get(m.User, user_id), s.get(m.ClientTaskProgress, pid), lease=lease, state="done",
                           items_done=3)
        s.commit()
    assert answer["mismatch"] is True and answer["task"]["state"] == "failed", answer
    with factory() as s:
        row = s.get(m.ClientTaskProgress, pid)
        assert (row.state, row.last_error_code, row.attempts, row.items_done) == (
            "failed", ct.DONE_CHECK_FAILED_CODE, 1, 3)
        assert s.query(m.AuditLog).filter(m.AuditLog.action == "client_task_progress_mismatch",
                                          m.AuditLog.resource_id == str(pid)).count() == 1


def test_the_overview_answers_past_a_done_check_that_fails_in_the_database(db, monkeypatch):
    """Two units, the first one's check failing in the database: it counts as not done, and the second one's check,
    the names and the rest of the page are still read."""
    engine, factory = db
    broken = dataclasses.replace(TASKS[ct.SCOPE_USER], key="test.broken", derive_done=_fails_in_the_database)
    fine = dataclasses.replace(TASKS[ct.SCOPE_USER], key="test.fine", derive_done=_done_in_the_database)
    monkeypatch.setattr(ct, "CATALOG", (broken, fine))
    user_id, _vault_id = _people_and_vault(factory)
    with factory() as s:
        for task in (broken, fine):
            ct.start_unit(s, task, user_id=user_id)
        s.commit()
        name = s.get(m.User, user_id).username
    with factory() as s:
        answer = cta.overview(s)
        s.rollback()
    mine = {u["key"]: (u["state"], u["person"]["username"]) for u in answer["units"]
            if u["person"] and u["person"]["id"] == str(user_id)}
    assert mine == {"test.broken": ("pending", name), "test.fine": ("done", name)}, answer["units"]
