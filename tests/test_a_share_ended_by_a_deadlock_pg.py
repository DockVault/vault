"""A zero-knowledge share that the database ends to break a deadlock (40P01) is answered busy, on a real PostgreSQL in
a throwaway container (docker; app/api/ecc_router.py grant_member_key, _busy_when_a_deadlock_ends_it).

The share locks the vault's row, then writes the person's key row, which waits for the person's account row. A
deletion of that account holds the account's row and comes to the vault's: a ring, and the database ends one of the
two. Ended there, the share wrote nothing and nothing caught it: the answer was the 500 of an unknown failure, which
no client tries again, where a wait for a lock that ran out is answered busy (503 with the wait). Here the ring is
closed by hand, one request through the application: the other side holds the account's row, waits until the share
waits for it, then asks for the vault's row with a longer deadlock_timeout, so the share is the one ended.
"""
import json
import threading
import time
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_deleting_an_account_in_a_case_pg import pg_url  # noqa: E402,F401
from app.api import api_server as S  # noqa: E402
from app.api import ecc_router as E  # noqa: E402
from app.core import endpoint_permissions  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.key_wrap_algorithms import DIRECT_DEK_ALGO  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


def _post(path, body):
    out = {}

    async def _drive():
        raw = json.dumps(body).encode()
        scope = {"type": "http", "http_version": "1.1", "method": "POST", "path": path, "raw_path": path.encode(),
                 "query_string": b"", "headers": [(b"content-type", b"application/json"),
                                                   (b"content-length", str(len(raw)).encode()),
                                                   (b"authorization", b"Bearer not-a-token")],
                 "client": ("127.0.0.1", 1234), "server": ("testserver", 80), "scheme": "http"}
        chunks = []

        async def receive():
            return {"type": "http.request", "body": raw, "more_body": False}

        async def send(msg):
            if msg["type"] == "http.response.start":
                out["status"] = msg["status"]
                out["headers"] = {k.decode().lower(): v.decode() for k, v in msg["headers"]}
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))

        await S.app(scope, receive, send)
        out["body"] = json.loads(b"".join(chunks) or b"null")

    run_coroutine(_drive(), timeout=60)
    return out["status"], out["headers"], out["body"]


@pytest.fixture
def scene(pg_url, monkeypatch):  # noqa: F811
    """A direct zero-knowledge vault whose owner holds its key, and a person with a key who is not a member."""
    monkeypatch.setattr(E, "_ecc_rate_limit", lambda *a, **k: None)
    monkeypatch.setattr(E, "_audit_zk", lambda *a, **k: None)
    monkeypatch.setattr(E, "_audit_key_proof_absent", lambda *a, **k: None)
    monkeypatch.setattr(E.zk_key_proof, "enforcement_enabled", lambda: False)
    monkeypatch.setattr(endpoint_permissions, "endpoint_permission_denial", lambda *a, **k: None)
    engine = create_engine(pg_url)
    made = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    s = made()
    owner = m.User(id=uuid.uuid4(), username="own-" + uuid.uuid4().hex[:8], password_hash="x",
                   role=m.RoleEnum.USER, is_active=True, is_locked=False)
    person = m.User(id=uuid.uuid4(), username="new-" + uuid.uuid4().hex[:8], password_hash="x",
                    role=m.RoleEnum.USER, is_active=True, is_locked=False)
    s.add_all([owner, person])
    s.flush()
    s.add(m.UserKeyPair(user_id=person.id, public_key="pub", fingerprint=uuid.uuid4().hex))
    vault = m.Vault(id=uuid.uuid4(), name="v", owner_id=owner.id, type="zero_knowledge",
                    key_wrapping_mode="direct", dek_version=1)
    s.add(vault)
    s.flush()
    s.add(m.VaultMemberKey(vault_id=vault.id, user_id=owner.id, wrapped_dek="w", ephemeral_public_key="e",
                           wrapping_algorithm=DIRECT_DEK_ALGO, key_version=1, is_active=True))
    s.commit()
    ids = (owner.id, person.id, vault.id)
    s.close()

    request_db = made()
    monkeypatch.setitem(S.app.dependency_overrides, S.get_db, lambda: request_db)
    monkeypatch.setitem(S.app.dependency_overrides, E.get_current_user,
                        lambda: request_db.get(m.User, ids[0]))
    try:
        yield engine, ids
    finally:
        request_db.close()
        engine.dispose()


def _waits_for_a_lock(engine, but_not) -> bool:
    with engine.connect() as c:
        return bool(c.execute(text("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                                   "AND wait_event_type = 'Lock' AND pid <> :me"), {"me": but_not}).scalar())


def test_a_share_ended_by_a_deadlock_is_answered_busy_and_writes_nothing(scene):
    """Mutation: the share without _busy_when_a_deadlock_ends_it: the database's error reaches the application's
    handler, which answers a deadlock as any unknown failure (500, no wait), caught."""
    engine, (owner, person, vault) = scene
    other = engine.connect()
    got = {}
    try:
        other.execute(text("BEGIN"))
        other.execute(text("SET LOCAL deadlock_timeout = '30s'"))
        me = other.execute(text("SELECT pg_backend_pid()")).scalar()
        other.execute(text("SELECT 1 FROM users WHERE id = :p FOR UPDATE"), {"p": person})

        def share():
            got["answer"] = _post(f"/ecc/vaults/{vault}/members",
                                  {"user_id": str(person), "wrapped_dek": "w", "ephemeral_public_key": "e"})
        side = threading.Thread(target=share, daemon=True)
        side.start()
        deadline = time.monotonic() + 20
        while not _waits_for_a_lock(engine, me):
            assert side.is_alive() and time.monotonic() < deadline, ("the share never waited", got)
            time.sleep(0.02)
        # The ring: the vault's row, which the share holds. The share's own deadlock check (1 s) ends it.
        other.execute(text("SELECT 1 FROM vaults WHERE id = :v FOR UPDATE"), {"v": vault})
        other.execute(text("ROLLBACK"))
        side.join(30)
        assert not side.is_alive()
    finally:
        other.close()
    status, headers, body = got["answer"]
    assert status == 503, (status, body)
    assert body == {"detail": S.BUSY_TRY_AGAIN, "reason": "busy"}
    assert headers["retry-after"] == "5"
    with engine.connect() as c:
        rows = c.execute(text("SELECT count(*) FROM vault_member_keys WHERE vault_id = :v AND user_id = :p"),
                         {"v": vault, "p": person}).scalar()
    assert rows == 0, "nothing of the share was written"


def test_the_share_still_writes_the_key_when_nothing_is_in_its_way(scene):
    """The control: the same request with no ring stores the person's key row."""
    engine, (owner, person, vault) = scene
    status, _headers, body = _post(f"/ecc/vaults/{vault}/members",
                                   {"user_id": str(person), "wrapped_dek": "w", "ephemeral_public_key": "e"})
    assert status == 200 and body["status"] == "ok", (status, body)
    with engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM vault_member_keys WHERE vault_id = :v AND user_id = :p"),
                         {"v": vault, "p": person}).scalar() == 1
