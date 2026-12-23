"""The registration of a post-quantum key on a real PostgreSQL, in a throwaway container (docker): what only
PostgreSQL shows.

- the rollback marker of keys: written with a person's first key, in its transaction, and not by a registration
  that was refused;
- a deadlock: another writer takes the person's key numbers row and then their account row, the opposite of the
  registration's order, while the registration holds the account row. PostgreSQL ends the registration (its wait for
  a deadlock is the shorter); its whole transaction runs again and succeeds, and the audit row queued for after the
  commit is handed on once. Ended three times in a row, the registration is answered busy, with its reason, and
  nothing is handed on.

tests/test_hybrid_key_routes.py holds the routes offline.
"""
import hashlib
import json
import os
import queue
import secrets
import shutil
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402

from app.api import hybrid_key_routes  # noqa: E402
from app.core import after_commit, deadlock_retry, pq_wrap_marker, recording_marker  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import rollback_markers as rbm  # noqa: E402
from app.services import hybrid_keys  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

# A shared test host may ask for its own prefix, so that its runs are told apart from others'.
_PG_NAME = os.environ.get("HYBRID_KEYS_PG_PREFIX", "dvhx-pg-hybridkeys") + "-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
_TEMPLATE = "hybridkeys_template"
NOW = datetime(2026, 12, 20, 12, 0, 0)
ENVELOPE = '{"v":1,"kdf":"x","sealed":"y"}'
ENVELOPE_SHA256 = hashlib.sha256(ENVELOPE.encode()).hexdigest()
# An envelope of the newer form: the only one a key is registered under.
SEEDS = '{"v":2,"envelope":"the bytes that hold the seeds"}'
SEEDS_SHA256 = hashlib.sha256(SEEDS.encode()).hexdigest()
KEY_OLD = bytes([1]) * 1665
KEY_NEW = bytes([2]) * 1665


@pytest.fixture(scope="module")
def server():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=hybridkeys", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = "postgresql+psycopg2://postgres:" + _PG_PW + f"@127.0.0.1:{port}/" + "{}"
    admin = None
    try:
        last = None
        for _ in range(45):
            try:
                admin = create_engine(url.format("hybridkeys"), isolation_level="AUTOCOMMIT")
                with admin.connect() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001 -- not up yet
                last = exc
                if admin is not None:
                    admin.dispose()
                admin = None
                time.sleep(1)
        if admin is None:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        with admin.connect() as c:
            c.execute(text(f"CREATE DATABASE {_TEMPLATE}"))
        made = create_engine(url.format(_TEMPLATE))
        try:
            m.Base.metadata.create_all(made)
        finally:
            made.dispose()
        yield SimpleNamespace(admin=admin, url=url)
    finally:
        if admin is not None:
            admin.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.fixture
def pg(server, monkeypatch):
    """An engine on a database of its own copied from the template; the build is 0.41.0. The audit rows queued for
    after a commit are collected in ``sent``."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.41.0")
    monkeypatch.setattr(rbm, "_utcnow", lambda: NOW)
    monkeypatch.setattr(hybrid_keys, "rewrap_setting", lambda: "on-unlock")
    rbm.install()
    sent = []
    monkeypatch.setitem(after_commit._HANDLERS, hybrid_keys.AUDIT, lambda items: sent.extend(items))
    name = "hk_" + secrets.token_hex(6)
    with server.admin.connect() as c:
        c.execute(text(f"CREATE DATABASE {name} TEMPLATE {_TEMPLATE}"))
    engine = create_engine(server.url.format(name), pool_size=5, max_overflow=5)
    try:
        yield SimpleNamespace(engine=engine, factory=sessionmaker(bind=engine, autocommit=False, autoflush=False),
                              sent=sent)
    finally:
        engine.dispose()
        with server.admin.connect() as c:
            c.execute(text(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))


def _person(pg, *, retired_key=None, envelope=SEEDS):
    with pg.factory() as db:
        user = m.User(id=uuid.uuid4(), username="p" + uuid.uuid4().hex[:8], password_hash="x",
                      role=m.RoleEnum.USER, is_active=True)
        db.add(user)
        db.flush()
        db.add(m.UserKeyPair(user_id=user.id, public_key="classical", encrypted_private_key=envelope,
                             fingerprint="f" * 64))
        db.add(m.ZkWebOnlyChoice(user_id=user.id, first_fetch_at=NOW - timedelta(days=40), web_only_chosen_at=NOW))
        if retired_key is not None:
            db.add(m.UserKeyComponent(user_id=user.id, key_suite_id=0x0102, generation=1, public_key="old",
                                      fingerprint=hybrid_keys.fingerprint(retired_key), status="retired",
                                      created_at=NOW, retired_at=NOW))
            db.add(m.UserKeyGeneration(user_id=user.id, key_suite_id=0x0102, last_generation=1))
        db.commit()
        return user.id, user.username


def _register(db, who, name, key, generation, envelope=SEEDS_SHA256):
    return lambda: hybrid_keys.register(db, who, name, key, "k", generation, envelope, NOW)


def _marker(pg) -> int:
    with pg.engine.connect() as c:
        return c.execute(text("SELECT count(*) FROM data_requirements WHERE key = :k"),
                         {"k": pq_wrap_marker.KEY}).scalar()


def test_the_marker_stands_before_any_key_and_a_refused_one_writes_nothing(pg):
    """A key is registered only under an envelope of the newer form, whose own write made the marker stand: so no
    key can be made without it. Under an older envelope the registration is refused and the marker stays away."""
    older, older_name = _person(pg, envelope=ENVELOPE)
    assert _marker(pg) == 0
    db = pg.factory()
    try:
        with pytest.raises(hybrid_keys.HybridKeyRefusal) as refused:
            deadlock_retry.run(db, _register(db, older, older_name, KEY_NEW, 1, envelope=ENVELOPE_SHA256))
        assert refused.value.reason == "envelope-differs"
        db.rollback()
        assert _marker(pg) == 0
    finally:
        db.close()
    who, name = _person(pg)
    assert _marker(pg) == 1
    db = pg.factory()
    try:
        with pytest.raises(hybrid_keys.HybridKeyRefusal) as refused:
            deadlock_retry.run(db, _register(db, who, name, KEY_NEW, 1, envelope="0" * 64))
        assert refused.value.reason == "envelope-differs"
        db.rollback()
        answer = deadlock_retry.run(db, _register(db, who, name, KEY_NEW, 1))
    finally:
        db.close()
    assert (answer["status"], answer["generation"], answer["created"]) == ("pending-pop", 1, True)
    assert _marker(pg) == 1
    assert len(pg.sent) == 1


def _crossing(pg, user_id, ready, failed):
    """The other writer: the person's key numbers row first, then their account row."""
    try:
        with pg.engine.connect() as c:
            t = c.begin()
            c.execute(text("SET LOCAL deadlock_timeout = '10s'"))
            c.execute(text("SELECT 1 FROM user_key_generations WHERE user_id = :u FOR UPDATE"), {"u": str(user_id)})
            ready.put(c.execute(text("SELECT pg_backend_pid()")).scalar())
            c.execute(text("SELECT 1 FROM users WHERE id = :u FOR UPDATE"), {"u": str(user_id)})
            t.commit()
    except Exception as exc:  # noqa: BLE001 -- told to the test, which fails on it
        failed.append(exc)


def _crossed_after_the_account_lock(pg, monkeypatch, times):
    """The registration's account lock, then (``times`` times) the other writer started and waiting for it."""
    real, left, threads, failed = hybrid_keys.lock_account, [times], [], []

    def crossed(db, user_id):
        real(db, user_id)
        if left[0] <= 0:
            return
        left[0] -= 1
        db.execute(text("SET LOCAL deadlock_timeout = '50ms'"))
        ready = queue.Queue()
        thread = threading.Thread(target=_crossing, args=(pg, user_id, ready, failed), daemon=True)
        thread.start()
        threads.append(thread)
        pid = ready.get(timeout=20)
        deadline = time.monotonic() + 20
        with pg.engine.connect() as c:
            while c.execute(text("SELECT count(*) FROM pg_stat_activity WHERE pid = :p AND wait_event_type = 'Lock'"),
                            {"p": pid}).scalar() == 0:
                assert time.monotonic() < deadline, "the other writer never waited for the account row"
                time.sleep(0.02)
    monkeypatch.setattr(hybrid_keys, "lock_account", crossed)
    return threads, failed, left


def test_a_deadlocked_registration_runs_again_and_hands_on_its_audit_once(pg, monkeypatch):
    who, name = _person(pg, retired_key=KEY_OLD)
    threads, failed, left = _crossed_after_the_account_lock(pg, monkeypatch, 1)
    ran = []
    real = hybrid_keys.register

    def counted(*args):
        ran.append(1)
        return real(*args)
    db = pg.factory()
    try:
        answer = deadlock_retry.run(db, lambda: counted(db, who, name, KEY_NEW, "k", 2, SEEDS_SHA256, NOW))
    finally:
        db.close()
    for thread in threads:
        thread.join(timeout=20)
    assert failed == [] and left == [0]
    assert len(ran) == 2, "the deadlock did not end the first run"
    assert (answer["generation"], answer["status"], answer["created"]) == (2, "pending-pop", True)
    assert [item["generation"] for item in pg.sent] == [2]
    with pg.engine.connect() as c:
        assert c.execute(text("SELECT last_generation FROM user_key_generations WHERE user_id = :u"),
                         {"u": str(who)}).scalar() == 2


def test_a_registration_deadlocked_past_the_reruns_is_answered_busy(pg, monkeypatch):
    who, name = _person(pg, retired_key=KEY_OLD)
    threads, failed, left = _crossed_after_the_account_lock(pg, monkeypatch, deadlock_retry.TRIES)
    db = pg.factory()
    try:
        with pytest.raises(Exception) as busy:
            run_coroutine(hybrid_key_routes._write(db, _register(db, who, name, KEY_NEW, 2)), timeout=120)
    finally:
        db.close()
    for thread in threads:
        thread.join(timeout=20)
    assert failed == [] and left == [0]
    refused = busy.value
    assert (refused.status_code, refused.detail, refused.more) == (
        503, "The vault is busy with this right now. Try again in a moment.", {"reason": "busy"})
    assert refused.headers["Retry-After"] == "5"
    assert pg.sent == []
    with pg.engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM user_key_components WHERE user_id = :u"),
                         {"u": str(who)}).scalar() == 1


# ---------------------------------------------------------------------------------- a key's row is never deleted

def _every_table(pg) -> dict:
    """Every row of every table of the database, as JSON text, by table."""
    with pg.engine.connect() as c:
        names = c.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1")).scalars()
        return {name: set(c.execute(text(f'SELECT row_to_json(t)::text FROM "{name}" t')).scalars())
                for name in list(names)}


def _changes(before: dict, after: dict) -> dict:
    return {name: (before[name] - after.get(name, set()), after.get(name, set()) - before[name])
            for name in set(before) | set(after) if before.get(name, set()) != after.get(name, set())}


def _rows_by_id(rows) -> dict:
    return {row["id"]: row for row in (json.loads(raw) for raw in rows)}


def test_a_registration_while_a_key_waits_writes_nothing(pg):
    """A registration never retires: while the person's key waits, another is refused, and no row of any table
    changes."""
    who, name = _person(pg)
    db = pg.factory()
    try:
        deadlock_retry.run(db, _register(db, who, name, KEY_OLD, 1))
        before = _every_table(pg)
        with pytest.raises(hybrid_keys.HybridKeyRefusal) as refused:
            deadlock_retry.run(db, _register(db, who, name, KEY_NEW, 2))
    finally:
        db.close()
    assert refused.value.reason == "waiting-exists"
    assert _changes(before, _every_table(pg)) == {}


# ------------------------------------------------------------- what was looked at before the lock, looked at again

def _another_tab(pg, change) -> None:
    """``change(db)`` in a transaction of its own, committed."""
    with pg.factory() as other:
        change(other)
        other.commit()


def _new_envelope(other, who):
    other.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == who).update(
        {"encrypted_private_key": '{"v":1,"kdf":"x","sealed":"another tab"}'})


def _a_key_of_another_tab(other, who):
    other.add(m.UserKeyComponent(user_id=who, key_suite_id=0x0102, generation=1, public_key="k",
                                 fingerprint=hybrid_keys.fingerprint(KEY_OLD), status="pending-pop", created_at=NOW))
    other.add(m.UserKeyGeneration(user_id=who, key_suite_id=0x0102, last_generation=1))


def _a_number_of_another_tab(other, who):
    other.add(m.UserKeyComponent(user_id=who, key_suite_id=0x0102, generation=1, public_key="k",
                                 fingerprint=hybrid_keys.fingerprint(KEY_OLD), status="retired", created_at=NOW,
                                 retired_at=NOW))
    other.add(m.UserKeyGeneration(user_id=who, key_suite_id=0x0102, last_generation=1))


def _a_hold(other, who):
    other.add(m.CredentialChange(target_user_id=who, kind="password", status="made", requested_by_name="admin",
                                 requested_at=datetime.utcnow(), applied_at=datetime.utcnow()))


@pytest.mark.parametrize("change, reason", [(_new_envelope, "envelope-differs"),
                                            (_a_key_of_another_tab, "waiting-exists"),
                                            (_a_number_of_another_tab, "generation-not-next"),
                                            (_a_hold, "zk-envelope-hold")],
                         ids=["the envelope", "a key of another tab", "a number of another tab",
                              "a hold on the envelope"])
def test_a_registration_sees_what_another_tab_committed_after_its_first_look(pg, change, reason):
    """The route looks (its hold check, and here every row the registration reads) before the account row's lock;
    another tab commits a change; the registration, under the lock, sees it."""
    from app.core import envelope_hold
    from app.services.zk_key_proof import KeyProofRefusal
    who, name = _person(pg)
    db = pg.factory()
    try:
        user = db.get(m.User, who)
        assert envelope_hold.held_until(db, user) is None
        assert db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == who).one().encrypted_private_key == SEEDS
        assert hybrid_keys.list_own(db, who) == {"components": [], "next_generation": 1}
        _another_tab(pg, lambda other: change(other, who))
        with pytest.raises((hybrid_keys.HybridKeyRefusal, KeyProofRefusal)) as refused:
            deadlock_retry.run(db, lambda: hybrid_keys.register(
                db, who, name, KEY_NEW, "k", 1, SEEDS_SHA256, NOW,
                still_held=lambda: envelope_hold.held_until(db, user)))
    finally:
        db.close()
    assert refused.value.reason == reason
    with pg.engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM user_key_components WHERE fingerprint = :f"),
                         {"f": hybrid_keys.fingerprint(KEY_NEW)}).scalar() == 0


def _a_version_2_envelope(other, who):
    from test_hybrid_key_routes import ENVELOPE_V2
    other.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == who).update({"encrypted_private_key": ENVELOPE_V2})


@pytest.mark.parametrize("change, replaces, reason", [
    (_new_envelope, True, "envelope-changed"),
    (_a_version_2_envelope, False, "envelope-form-older"),
    (_a_key_of_another_tab, False, "components-not-kept")],
    ids=["the envelope", "a version-2 envelope", "a key of another tab"])
def test_an_envelope_write_sees_what_another_tab_committed_after_its_first_look(pg, monkeypatch, change, replaces,
                                                                               reason):
    """PUT /ecc/keys/private reads the stored envelope before its proof; another tab commits a change before the
    account row's lock; under the lock, the write sees it, refuses, and leaves the other tab's change as it was."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from test_hybrid_key_routes import ENVELOPE_V1_NEXT, _sha, refusal, replace
    from app.api import api_server, ecc_router
    monkeypatch.setattr(api_server, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(ecc_router._rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))
    who, _name = _person(pg, envelope=ENVELOPE)
    public = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    _another_tab(pg, lambda other: other.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == who).update(
        {"public_key": public}))
    real, crossed = hybrid_keys.lock_account, []

    def lock_after_another_tab(db, user_id):
        if not crossed:
            crossed.append(1)
            _another_tab(pg, lambda other: change(other, who))
        return real(db, user_id)
    monkeypatch.setattr(hybrid_keys, "lock_account", lock_after_another_tab)
    with pg.engine.connect() as c:
        before = c.execute(text("SELECT encrypted_private_key FROM user_keypairs WHERE user_id = :u"),
                           {"u": str(who)}).scalar()
    assert before == ENVELOPE
    world = SimpleNamespace(factory=pg.factory, gone=False, temp=False)
    fields = {"replaces": _sha(ENVELOPE)} if replaces else {}
    status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT, **fields)
    assert crossed == [1]
    assert (status, answer) == refusal(reason)
    with pg.engine.connect() as c:
        after = c.execute(text("SELECT encrypted_private_key FROM user_keypairs WHERE user_id = :u"),
                          {"u": str(who)}).scalar()
    assert after != ENVELOPE_V1_NEXT


def test_a_waiting_key_beaten_to_active_is_retired_and_nothing_else_changes(pg, monkeypatch):
    """The possession check's own transaction, with its cryptographic checks passed by stand-ins: another key is
    already active, so this waiting key is retired. Only its row changes, and only its status and retired_at."""
    from app.services import zk_key_proof
    who, name = _person(pg)
    db = pg.factory()
    try:
        active = deadlock_retry.run(db, _register(db, who, name, KEY_OLD, 1))
        db.query(m.UserKeyComponent).filter(m.UserKeyComponent.id == uuid.UUID(active["component_id"])).update(
            {"status": "active", "pop_verified_at": NOW})
        # The race: this key was registered while the other still waited, which another tab then made active.
        waiting = {"component_id": str(uuid.uuid4())}
        db.add(m.UserKeyComponent(id=uuid.UUID(waiting["component_id"]), user_id=who, key_suite_id=0x0102,
                                  generation=2, public_key="k", fingerprint=hybrid_keys.fingerprint(KEY_NEW),
                                  status="pending-pop", created_at=NOW))
        db.query(m.UserKeyGeneration).filter(m.UserKeyGeneration.user_id == who).update({"last_generation": 2})
        db.commit()
    finally:
        db.close()
    monkeypatch.setattr(hybrid_keys, "key_proof_transcript", lambda **_fields: b"transcript")
    monkeypatch.setattr(zk_key_proof, "expected_mac", lambda *_args: b"m" * 48)
    monkeypatch.setattr(hybrid_keys, "pop_answer", lambda *_args: b"a" * 48)
    captured = {"component_id": uuid.UUID(waiting["component_id"]), "challenge_id": str(uuid.uuid4()),
                "nonce": "bm9uY2U=", "generation": 2, "public_key": KEY_NEW, "server_private_pem": "pem",
                "challenge": b"c" * 32, "expiry": 1_800_000_000}
    body = {"answer": b"a" * 48, "envelope_sha256": SEEDS_SHA256}
    before = _every_table(pg)
    db = pg.factory()
    try:
        with pytest.raises(hybrid_keys.HybridKeyRefusal) as refused:
            deadlock_retry.run(db, lambda: hybrid_keys.prove_possession(db, who, name, captured, body, b"{}", b"m" * 48,
                                                                        NOW))
    finally:
        db.close()
    assert refused.value.reason == "active-exists"
    changes = _changes(before, _every_table(pg))
    assert set(changes) == {"user_key_components"}
    gone, made = (_rows_by_id(rows) for rows in changes["user_key_components"])
    assert set(gone) == set(made) == {waiting["component_id"]}
    old, now = gone[waiting["component_id"]], made[waiting["component_id"]]
    assert {k for k in old if old[k] != now[k]} == {"status", "retired_at"}
    assert (old["status"], now["status"]) == ("pending-pop", "retired")


# ------------------------------------------------------------------ the wait and the statements, looked at again

def _waiting_person(pg) -> tuple:
    """A person with a real classical key and an older-format envelope, whose 30 days have not passed."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    public = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    with pg.factory() as db:
        user = m.User(id=uuid.uuid4(), username="w" + uuid.uuid4().hex[:8], password_hash="x",
                      role=m.RoleEnum.USER, is_active=True)
        db.add(user)
        db.flush()
        db.add(m.UserKeyPair(user_id=user.id, public_key=public, encrypted_private_key=ENVELOPE, fingerprint="f" * 64))
        db.commit()
        return user.id, public


def _cross_at_the_next_lock(monkeypatch, pg, change, who):
    """The next lock of the account row, once armed: another tab commits ``change`` first."""
    real, armed, crossed = hybrid_keys.lock_account, [], []

    def lock(db, user_id):
        if armed and not crossed:
            crossed.append(1)
            _another_tab(pg, lambda other: change(other, who))
        return real(db, user_id)
    monkeypatch.setattr(hybrid_keys, "lock_account", lock)
    return armed, crossed


def _a_number_given(other, who):
    other.add(m.UserKeyGeneration(user_id=who, key_suite_id=0x0102, last_generation=1))


def _the_web_only_choice(other, who):
    other.add(m.ZkWebOnlyChoice(user_id=who, first_fetch_at=NOW, web_only_chosen_at=NOW))


@pytest.mark.parametrize("change", [_a_number_given, _the_web_only_choice], ids=["a number given", "web only"])
def test_a_first_new_format_envelope_sees_what_another_tab_committed_before_the_lock(pg, monkeypatch, change):
    """Whether the write is a first, and whether the wait is over, are looked at under the account row's lock: a
    number given, or the web-only choice made, in another tab after the route's first look lets the write through.
    Without the other tab's change the write is refused pq-key-waiting."""
    from test_hybrid_key_routes import ENVELOPE_V2, _sha, refusal, replace
    from test_hybrid_key_wait import READS
    from app.api import api_server, ecc_router
    monkeypatch.setattr(api_server, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(ecc_router._rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))
    monkeypatch.setattr(hybrid_keys, "rewrap_setting", lambda: "on-unlock")
    monkeypatch.setattr(hybrid_keys, "now", lambda: NOW)
    world = SimpleNamespace(factory=pg.factory, gone=False, temp=False)
    alone, public = _waiting_person(pg)
    assert replace(world, alone, public, ENVELOPE_V2, headers=(READS,), replaces=_sha(ENVELOPE))[:3:2] == refusal(
        "pq-key-waiting")
    who, public = _waiting_person(pg)
    armed, crossed = _cross_at_the_next_lock(monkeypatch, pg, change, who)
    armed.append(1)
    status, _h, answer = replace(world, who, public, ENVELOPE_V2, headers=(READS,), replaces=_sha(ENVELOPE))
    assert crossed == [1]
    assert (status, answer["envelope_sha256"]) == (200, _sha(ENVELOPE_V2))


def _a_fetch_without_the_header(other, who):
    other.add(m.ZkWebOnlyChoice(user_id=who, first_fetch_at=NOW))
    other.add(m.ZkEnvelopeFetch(user_id=who, client_kind="token", client_ref="an older app", client_name="old",
                                last_fetch_at=NOW, last_listed_v2=False, last_without_header_at=NOW))


def test_a_web_only_statement_sees_a_fetch_another_tab_committed_before_the_lock(pg, monkeypatch):
    """The statement's challenge is issued while every fetch read the new format; an older app fetches the envelope
    before the statement takes the account row's lock; under the lock the choice is no longer offered."""
    from test_hybrid_key_routes import refusal
    from test_hybrid_key_wait import WEB_ONLY, _challenge, _mac, state
    from app.api import ecc_router
    monkeypatch.setattr(ecc_router._rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))
    monkeypatch.setattr(hybrid_keys, "now", lambda: NOW)
    monkeypatch.setattr(hybrid_keys, "rewrap_setting", lambda: "on-unlock")
    world = SimpleNamespace(factory=pg.factory, gone=False, temp=False)
    who, public = _waiting_person(pg)
    armed, crossed = _cross_at_the_next_lock(monkeypatch, pg, _a_fetch_without_the_header, who)
    issued, server = _challenge(world, who)
    armed.append(1)
    status, _h, answer = state(world, who, WEB_ONLY, issued=issued, mac=_mac(issued, server, who, public, WEB_ONLY))
    assert crossed == [1]
    assert (status, answer) == refusal("web-only-not-offered")
    with pg.engine.connect() as c:
        assert c.execute(text("SELECT web_only_chosen_at FROM zk_web_only_choices WHERE user_id = :u"),
                         {"u": str(who)}).scalar() is None


def test_two_first_fetches_at_once_make_one_row_each(pg, monkeypatch):
    """The first fetch of a client, in two transactions at once: the account row's lock orders them, and the second
    finds the first's rows (one fetch row, one first-fetch row), never a duplicate key."""
    who, _public = _waiting_person(pg)
    first, second = pg.factory(), pg.factory()
    try:
        hybrid_keys.lock_account(first, who)
        done = []
        def later():
            return hybrid_keys.record_fetch(second, who, "token", "r", "an app", True, NOW + timedelta(seconds=1))
        thread = threading.Thread(target=lambda: done.append(deadlock_retry.run(second, later)), daemon=True)
        thread.start()
        time.sleep(0.5)
        assert done == [], "the second waits for the account row"
        hybrid_keys.record_fetch(first, who, "token", "r", "an app", False, NOW)
        thread.join(timeout=20)
        assert len(done) == 1
    finally:
        first.close()
        second.close()
    with pg.engine.connect() as c:
        assert c.execute(text("SELECT count(*), bool_and(last_listed_v2), min(last_without_header_at) "
                              "FROM zk_envelope_fetches WHERE user_id = :u"), {"u": str(who)}).one() == (1, True, NOW)
        assert c.execute(text("SELECT first_fetch_at FROM zk_web_only_choices WHERE user_id = :u"),
                         {"u": str(who)}).scalar() == NOW


def test_a_registration_with_a_first_new_format_envelope_sees_what_another_tab_committed_before_the_lock(pg,
                                                                                                    monkeypatch):
    """POST /ecc/keys/register with an envelope of the new format: whether the wait is over is looked at under the
    account row's lock, so a web-only choice another tab commits before it lets the registration through; without it
    the registration is refused pq-key-waiting and stores nothing."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from test_hybrid_key_routes import ENVELOPE_V2, call, refusal
    from test_hybrid_key_wait import READS
    from app.api import ecc_router
    monkeypatch.setattr(ecc_router._rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))
    monkeypatch.setattr(ecc_router, "_verify_registration_pop", lambda db, user, request: None)
    monkeypatch.setattr(ecc_router.zk_notices, "key_registered", lambda db, user: None)
    monkeypatch.setattr(hybrid_keys, "rewrap_setting", lambda: "on-unlock")
    monkeypatch.setattr(hybrid_keys, "now", lambda: NOW)
    world = SimpleNamespace(factory=pg.factory, gone=False, temp=False)

    def newcomer():
        with pg.factory() as db:
            user = m.User(id=uuid.uuid4(), username="n" + uuid.uuid4().hex[:8], password_hash="x",
                          role=m.RoleEnum.USER, is_active=True)
            db.add(user)
            db.commit()
            return user.id

    def register(who):
        public = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        return call(world, who, "POST", {"public_key": public, "encrypted_private_key": ENVELOPE_V2},
                    path="/ecc/keys/register", headers=(READS,))

    def stored(who):
        with pg.engine.connect() as c:
            return c.execute(text("SELECT encrypted_private_key FROM user_keypairs WHERE user_id = :u"),
                             {"u": str(who)}).scalar()
    alone = newcomer()
    assert register(alone)[:3:2] == refusal("pq-key-waiting") and stored(alone) is None
    who = newcomer()
    armed, crossed = _cross_at_the_next_lock(monkeypatch, pg, _the_web_only_choice, who)
    armed.append(1)
    assert register(who)[0] == 201 and crossed == [1]
    assert stored(who) == ENVELOPE_V2


def test_the_marker_question_counts_every_spelling_the_reader_counts_on_postgresql(pg):
    """PostgreSQL's LIKE and replace() read an escape as text: no newer spelling passes the first look, and the
    version-1 writer's own text is the only one left out."""
    from test_pq_markers import SPELLINGS
    for value, newer in SPELLINGS:
        with pg.factory() as db:
            user = m.User(id=uuid.uuid4(), username="p" + uuid.uuid4().hex[:8], password_hash="x",
                          role=m.RoleEnum.USER, is_active=True)
            db.add(user)
            db.flush()
            db.add(m.UserKeyPair(user_id=user.id, public_key="pk", fingerprint="f" * 64,
                                 encrypted_private_key=value))
            db.commit()
            assert pq_wrap_marker.newer_envelope_exists(db) is newer, value[:40]
            db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == user.id).delete()
            db.query(m.User).filter(m.User.id == user.id).delete()
            db.commit()


# ------------------------------------------------------------------------- the possession check, two at once

def _pending_key_with_challenges(pg, count):
    from app.core.security import encrypt_secret
    who, name = _person(pg)
    key = uuid.uuid4()
    ids = [uuid.uuid4() for _ in range(count)]
    with pg.factory() as db:
        db.add(m.UserKeyComponent(id=key, user_id=who, key_suite_id=0x0102, generation=1, public_key="k",
                                  fingerprint=hybrid_keys.fingerprint(KEY_NEW), status="pending-pop", created_at=NOW))
        db.add(m.UserKeyGeneration(user_id=who, key_suite_id=0x0102, last_generation=1))
        db.flush()
        for challenge in ids:
            db.add(m.ZkAccountChallenge(id=challenge, user_id=who, op=hybrid_keys.OP_HYBRID_KEY, component_id=key,
                                        challenge_sealed=encrypt_secret("Y2hhbGxlbmdl"),
                                        server_private_key_sealed=encrypt_secret("pem"), nonce="bm9uY2U=",
                                        expires_at=NOW + timedelta(minutes=5), created_at=NOW))
        db.commit()
    return who, name, key, ids


def _stand_in_checks(monkeypatch):
    from app.services import zk_key_proof
    monkeypatch.setattr(hybrid_keys, "key_proof_transcript", lambda **_fields: b"transcript")
    monkeypatch.setattr(zk_key_proof, "expected_mac", lambda *_args: b"m" * 48)
    monkeypatch.setattr(hybrid_keys, "pop_answer", lambda *_args: b"a" * 48)


def test_two_proofs_of_one_key_at_once_make_it_active_once_and_retire_nothing(pg, monkeypatch):
    """Both challenges are spent while the key still waits; the first proof makes it active; the second finds it
    no longer waiting and is refused, and the person's only active key stays active."""
    _stand_in_checks(monkeypatch)
    who, name, key, _ids = _pending_key_with_challenges(pg, 0)
    body = {"answer": b"a" * 48, "envelope_sha256": SEEDS_SHA256}
    # What the two consumptions gave, both taken while the key still waited.
    taken = [{"component_id": key, "challenge_id": str(uuid.uuid4()), "nonce": "bm9uY2U=", "generation": 1,
              "public_key": KEY_NEW, "server_private_pem": "pem", "challenge": b"c" * 32, "expiry": 1_800_000_000}
             for _ in range(2)]
    db = pg.factory()
    try:
        answer = deadlock_retry.run(db, lambda: hybrid_keys.prove_possession(db, who, name, taken[0], body, b"{}",
                                                                             b"m" * 48, NOW))
        assert answer["status"] == "active"
        before = _every_table(pg)
        with pytest.raises(hybrid_keys.HybridKeyRefusal) as refused:
            deadlock_retry.run(db, lambda: hybrid_keys.prove_possession(db, who, name, taken[1], body, b"{}",
                                                                        b"m" * 48, NOW))
    finally:
        db.close()
    assert refused.value.reason == "pop-challenge-unavailable"
    assert _changes(before, _every_table(pg)) == {}
    with pg.engine.connect() as c:
        assert c.execute(text("SELECT status FROM user_key_components WHERE id = :k"), {"k": str(key)}).scalar() \
            == "active"


def test_a_challenge_answered_for_an_account_going_away_is_account_gone(pg, monkeypatch):
    """The consumption takes the account row first, then the challenge (the house order): when the account went
    while the request ran, the answer is account-gone, not a challenge said to be unavailable."""
    who, _name, key, (challenge,) = _pending_key_with_challenges(pg, 1)
    _another_tab(pg, lambda other: other.query(m.User).filter(m.User.id == who).delete())
    db = pg.factory()
    try:
        with pytest.raises(hybrid_keys.HybridKeyRefusal) as refused:
            deadlock_retry.run(db, lambda: hybrid_keys.consume_challenge(db, who, str(challenge), str(key), NOW))
    finally:
        db.close()
    assert refused.value.reason == hybrid_keys.WIRE_REASONS["account-gone"]
