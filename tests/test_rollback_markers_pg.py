"""The rows that stop an earlier release, when two transactions change their state at once, on a real PostgreSQL in a
throwaway container (docker; app/core/rollback_markers.py).

  * an account is made an administrator while a credential without administrator power is made for it: neither
    transaction alone finds the row's state (one sees a user's credential, the other an administrator without one),
    so each must ask only once the other has committed. The row's turn (an advisory lock held to the commit) makes
    the later one wait and then see both: the row is there. Without the turn neither writes it;
  * a transaction that read the settings before it waited for the turn reads them again after it: a narrower
    discovery saved meanwhile keeps the discovery row;
  * a save of where the administration answers from waits for the row's turn another transaction holds, then reads
    the save and writes the row; the host's clear removes it;
  * the temporary administrators' row asks for 0.39.0 while an account of a run is active or an
    administrator, with the role read as PostgreSQL stores it, and the other rows still ask for 0.37.0.

tests/test_rollback_markers.py covers the rest offline.
"""
import secrets
import shutil
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import recording_marker  # noqa: E402
from app.core import rollback_markers as rbm  # noqa: E402
from app.core import settings_store  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-rollback-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)


@pytest.fixture(scope="module")
def engine():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=rollbackdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/rollbackdb"
    made = None
    try:
        last = None
        for _ in range(45):
            try:
                made = create_engine(url)
                with made.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        m.Base.metadata.create_all(made)
        yield made
    finally:
        if made is not None:
            made.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.fixture
def make(engine, monkeypatch):
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.37.0")
    with engine.begin() as c:
        c.execute(text("DROP TABLE IF EXISTS data_requirements"))
        c.execute(text("DELETE FROM temporary_credentials"))
        c.execute(text("DELETE FROM users"))
        c.execute(text("DELETE FROM system_settings"))
        c.execute(text("DELETE FROM managed_settings"))
    return sessionmaker(bind=engine, autoflush=False)


def _rows(engine):
    with engine.connect() as c:
        if c.execute(text("SELECT to_regclass('data_requirements')")).scalar() is None:
            return set()
        return {r[0] for r in c.execute(text("SELECT key FROM data_requirements"))}


def _waiting_for_the_turn(engine) -> bool:
    with engine.connect() as c:
        return c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted "
                              "AND classid = :c"), {"c": rbm.LOCK_CLASS}).scalar() > 0


def test_a_promotion_and_a_credential_made_at_once_keep_the_row(make, engine, monkeypatch):
    """Mutation: _take_turn doing nothing leaves no row (and the second commit never waits): caught."""
    setup = make()
    xavier = m.User(id=uuid.uuid4(), username="xavier", password_hash="x", role=m.RoleEnum.USER, is_active=True)
    setup.add(xavier)
    setup.commit()
    xid = xavier.id
    setup.close()

    asked, go, out = threading.Event(), threading.Event(), {}
    real = rbm.sync

    def held(db, key, **kw):
        there = real(db, key, **kw)
        if threading.current_thread().name == "mint" and key == rbm.CREDENTIALS:
            out["mint_saw"] = there
            asked.set()
            go.wait(20)
        return there
    monkeypatch.setattr(rbm, "sync", held)

    def mint():
        db = make()
        try:
            now = datetime.utcnow()
            db.add(m.TemporaryCredential(user_id=xid, temp_username="t-" + uuid.uuid4().hex[:10],
                                         credential_hash="x", minted_with_admin_power=False, is_active=True,
                                         deactivate_at=now + timedelta(minutes=30),
                                         expires_at=now + timedelta(minutes=30)))
            db.commit()
        finally:
            db.close()

    def promote():
        db = make()
        try:
            db.get(m.User, xid).role = m.RoleEnum.ADMIN
            db.commit()
            out["promoted"] = True
        finally:
            db.close()

    first = threading.Thread(target=mint, name="mint")
    first.start()
    assert asked.wait(20), "the mint never reached its row"
    second = threading.Thread(target=promote, name="promote")
    second.start()
    deadline = time.monotonic() + 10
    while not _waiting_for_the_turn(engine) and second.is_alive() and time.monotonic() < deadline:
        time.sleep(0.05)
    out["second_waited"] = second.is_alive() and _waiting_for_the_turn(engine)
    go.set()
    first.join(30)
    second.join(30)
    assert out == {"mint_saw": False, "second_waited": True, "promoted": True}
    assert rbm.CREDENTIALS in _rows(engine)


def test_the_settings_are_read_again_after_the_turn(make, engine):
    """A transaction that read the settings (they are kept for the rest of it) and then waits for the row's turn reads
    them again: a narrower discovery saved meanwhile keeps the row. Mutation: dropping settings_store.forget from
    _take_turn answers from what it read first, and removes the row: caught."""
    reader = make()
    assert settings_store.global_settings(reader) == {}
    saver = make()
    settings_store.write(saver, "global", {"directory_discovery": "exact_username"})
    saver.commit()
    saver.close()
    assert rbm.DISCOVERY in _rows(engine)
    assert rbm.sync(reader, rbm.DISCOVERY) is True
    reader.commit()
    reader.close()
    assert rbm.DISCOVERY in _rows(engine)


def test_one_person_choosing_privacy_while_another_gives_it_up_keeps_the_row(make, engine, monkeypatch):
    """Ben's choice keeps the row; Ann chooses hers (the row refreshed, not yet committed) while Ben gives his up. Ben's
    transaction, the later, must see Ann's choice: without the turn it found none, waited only for the row itself, and
    removed it once Ann committed. Mutation: _take_turn doing nothing: caught."""
    setup = make()
    ann = m.User(id=uuid.uuid4(), username="ann", password_hash="x", role=m.RoleEnum.USER, is_active=True)
    ben = m.User(id=uuid.uuid4(), username="ben", password_hash="x", role=m.RoleEnum.USER, is_active=True,
                 findable_by="contacts")
    setup.add_all([ann, ben])
    setup.commit()
    ids = (ann.id, ben.id)
    setup.close()
    assert rbm.PRIVACY in _rows(engine)

    asked, go, out = threading.Event(), threading.Event(), {}
    real = rbm.sync

    def held(db, key, **kw):
        there = real(db, key, **kw)
        if threading.current_thread().name == "ann" and key == rbm.PRIVACY:
            out["ann_saw"] = there
            asked.set()
            go.wait(20)
        return there
    monkeypatch.setattr(rbm, "sync", held)

    def choose(which, value):
        db = make()
        try:
            db.get(m.User, ids[which]).findable_by = value
            db.commit()
        finally:
            db.close()

    first = threading.Thread(target=choose, args=(0, "nobody"), name="ann")
    first.start()
    assert asked.wait(20), "Ann's change never reached its row"
    second = threading.Thread(target=choose, args=(1, None), name="ben")
    second.start()
    deadline = time.monotonic() + 10
    while not _waiting_for_the_turn(engine) and second.is_alive() and time.monotonic() < deadline:
        time.sleep(0.05)
    out["ben_waited"] = second.is_alive() and _waiting_for_the_turn(engine)
    go.set()
    first.join(30)
    second.join(30)
    assert out == {"ann_saw": True, "ben_waited": True}
    assert rbm.PRIVACY in _rows(engine)


def _mint(db, uid, **kw):
    now = datetime.utcnow()
    cred = m.TemporaryCredential(user_id=uid, temp_username="t-" + uuid.uuid4().hex[:10], credential_hash="x",
                                 is_active=True, deactivate_at=now + timedelta(minutes=30),
                                 expires_at=now + timedelta(minutes=30), **kw)
    db.add(cred)
    return cred


def _admin(make):
    db = make()
    admin = m.User(id=uuid.uuid4(), username="adele", password_hash="x", role=m.RoleEnum.ADMIN, is_active=True)
    db.add(admin)
    db.commit()
    uid = admin.id
    db.close()
    return uid


def test_a_row_whose_turn_never_comes_is_written_and_the_commit_goes_through(make, engine):
    """Another connection holds the row's turn; the commit's own question times out. The change still commits, and
    the row is written without asking (an extra row only asks for one more start of the newer release; a missing one
    lets 0.36 start on data it cannot honour). Mutation: dropping the savepoint fallback fails the commit: caught."""
    uid = _admin(make)
    with engine.connect() as holder:        # its transaction begins with the lock and holds it to the rollback
        holder.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"),
                       {"c": rbm.LOCK_CLASS, "k": rbm.KEYS.index(rbm.CREDENTIALS) + 1})
        db = make()
        try:
            db.execute(text("SET LOCAL lock_timeout = '300ms'"))
            _mint(db, uid, minted_with_admin_power=True)
            db.commit()
        finally:
            db.close()
        holder.rollback()
    with engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM temporary_credentials")).scalar() == 1
    # the credential has administrator power: the state would not hold the row, but its question never ran
    assert rbm.CREDENTIALS in _rows(engine)
    # the next pass brings it in line
    db = make()
    assert rbm.sync(db, rbm.CREDENTIALS) is False
    db.commit()
    db.close()
    assert rbm.CREDENTIALS not in _rows(engine)


def test_a_change_made_in_a_nested_transaction_is_synced_at_the_outer_commit(make, engine):
    """Mutation: syncing at the nested commit only (or not seeing what it flushed) leaves no row: caught."""
    uid = _admin(make)
    db = make()
    try:
        with db.begin_nested():
            _mint(db, uid, minted_with_admin_power=False)
        assert rbm.CREDENTIALS not in _rows(engine)
        db.commit()
    finally:
        db.close()
    assert rbm.CREDENTIALS in _rows(engine)


def test_the_work_a_step_queues_after_its_commit_runs_once_its_rows_can_be_read(make, engine, monkeypatch):
    """An administrator demoted moves a row, so the markers are brought in line under a savepoint inside the commit,
    and SQLAlchemy calls the after-commit listeners when a savepoint is released: the work the step queued
    (app/core/after_commit.py; a demotion's is the close of the person's sessions) still waits for the commit itself,
    and its handler reads the new role from another connection. Mutation: the dispatcher handing the work over at a
    release (its handler read the old role): caught."""
    from sqlalchemy import event
    from app.core import after_commit
    uid = _admin(make)
    seen, released = [], []

    def role():
        with engine.connect() as c:
            return c.execute(text("SELECT role FROM users WHERE id = :id"), {"id": uid}).scalar()

    def handle(items):
        seen.append((list(items), role()))
    monkeypatch.setitem(after_commit._HANDLERS, "test-step", handle)
    before = role()
    db = make()
    event.listen(db, "after_commit", lambda session: released.append(session.in_nested_transaction()))
    try:
        db.get(m.User, uid).role = m.RoleEnum.USER
        after_commit.later(db, "test-step", "told")
        db.commit()
    finally:
        db.close()
    assert True in released, "no savepoint was released inside the commit: the markers' path was not taken"
    after = role()
    assert after != before
    assert seen == [(["told"], after)]


def test_a_saved_narrowing_of_the_administration_waits_for_the_turn_and_keeps_the_row(make, engine):
    """One transaction holds the row's turn, having found no narrowing (its sync done, its commit not); a save of the
    networks through the registry commits meanwhile: its sync waits for the turn, then reads the save and writes the
    row. The host's clear (clear-admin-access) then removes it. Mutation: the turn not taken (_take_turn returning at
    once): the save does not wait for it: caught."""
    from app.core import admin_access_settings  # noqa: F401 -- registers the two settings
    from app.core import setting_changes
    from app.core import settings_registry as registry
    holder = make()
    assert rbm.sync(holder, rbm.ADMIN_ACCESS) is False
    done = {}

    def save():
        db = make()
        try:
            registry.store(db, "admin_access_networks", ["10.0.0.0/8"], by_name="ada")
            db.commit()
            done["ok"] = True
        except Exception as exc:  # noqa: BLE001 -- said by the assertion below
            done["error"] = repr(exc)
        finally:
            db.close()
    saver = threading.Thread(target=save)
    saver.start()
    deadline = time.time() + 20
    while not _waiting_for_the_turn(engine) and saver.is_alive() and time.time() < deadline:
        time.sleep(0.05)
    waited = _waiting_for_the_turn(engine)
    holder.commit()
    holder.close()
    saver.join(30)
    assert waited and done.get("ok"), (waited, done)
    assert rbm.ADMIN_ACCESS in _rows(engine)
    db = make()
    try:
        assert setting_changes.clear_by_host(db, "admin_access_networks", by_name="operator@host") is not None
        db.commit()
    finally:
        db.close()
    assert rbm.ADMIN_ACCESS not in _rows(engine)


# --------------------------------------------------------------------------- temporary administrators

def _run_administrator(make, *, active=True, role=m.RoleEnum.ADMIN):
    """An account made for a run of the administration on demand, as the host makes one; its id."""
    db = make()
    try:
        user = m.User(id=uuid.uuid4(), username="run-admin-" + uuid.uuid4().hex[:20], password_hash="x", role=role,
                      is_active=active, admin_run_id=uuid.uuid4().hex)
        db.add(user)
        db.commit()
        return user.id
    finally:
        db.close()


def _asked(engine) -> dict:
    with engine.connect() as c:
        if c.execute(text("SELECT to_regclass('data_requirements')")).scalar() is None:
            return {}
        return dict(c.execute(text("SELECT key, requires_at_least FROM data_requirements")).fetchall())


def test_the_row_asks_for_0_39_0_while_an_account_is_left(make, engine, monkeypatch):
    """On PostgreSQL (the role stored by name in its enum type, the column found by the inspector): the account
    keeps the row, asking for 0.39.0, while it is active or an administrator; kept as a user and inactive it holds
    none; made active again it holds it again."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.39.0")
    kept = _run_administrator(make)
    assert _asked(engine).get(rbm.RUN_ADMINISTRATORS) == "0.39.0"
    db = make()
    try:
        user = db.get(m.User, kept)
        user.is_active = False
        db.commit()
        assert rbm.RUN_ADMINISTRATORS in _rows(engine), "still an administrator"
        user.role = m.RoleEnum.USER
        user.is_locked = True
        db.commit()
        assert rbm.RUN_ADMINISTRATORS not in _rows(engine)
        user.is_active = True
        db.commit()
        assert _asked(engine).get(rbm.RUN_ADMINISTRATORS) == "0.39.0"
    finally:
        db.close()


def test_downgrade_blockers_names_it(make, engine, monkeypatch):
    """Going back to 0.38.1, the host's answer names the row with 0.39.0 and no row 0.38.1 reads; going back to
    0.39.0, nothing of it."""
    from app.core import compliance_marker, host_compliance
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.39.0")
    monkeypatch.setattr(compliance_marker, "sync", lambda db, **kw: False)
    uid = _admin(make)
    db = make()
    try:
        _mint(db, uid, minted_with_admin_power=False)
        db.commit()
    finally:
        db.close()
    _run_administrator(make, active=False)
    for target, expected in (("0.38.1", [(rbm.RUN_ADMINISTRATORS, "0.39.0")]), ("0.39.0", [])):
        db = make()
        try:
            named = [(b["key"], b["requires_at_least"]) for b in host_compliance.downgrade_blockers(db, target)
                     if b["key"] in rbm.KEYS]
        finally:
            db.close()
        assert named == expected, target


def test_the_other_rows_still_ask_for_0_37_0(make, engine, monkeypatch):
    """Built as 0.39.0, the credential's row beside the temporary administrators' still asks for 0.37.0."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.39.0")
    uid = _admin(make)
    db = make()
    try:
        _mint(db, uid, minted_with_admin_power=False)
        db.commit()
    finally:
        db.close()
    _run_administrator(make, role=m.RoleEnum.USER)
    asked = _asked(engine)
    assert asked.get(rbm.CREDENTIALS) == "0.37.0"
    assert asked.get(rbm.RUN_ADMINISTRATORS) == "0.39.0"
