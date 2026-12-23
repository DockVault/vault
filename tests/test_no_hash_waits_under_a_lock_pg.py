"""No request waits for its turn at the password hashes while it holds a lock of the database: on a real PostgreSQL in a
throwaway container (docker).

Each time a request comes for a turn, where it may stand in line for seconds, it is looked at from another connection:
it may hold no advisory lock, and no transaction that has written or locked a row, because whoever waits for that lock
would wait for the hash too, and one of them may hold the very turn it waits for.

  * an administrator adds an account, and sets somebody's password together with their address and their storage;
  * an invitation an administrator made is accepted: the inviter's row is held only once the password is hashed;
  * a password is set with a reset link: the account's turn at its sessions comes after the hash;
  * a temporary credential is made with a vault's password and a passcode: the account's turn at its credentials comes
    after its three hashes;
  * two such credentials of one account at once, where a limit leaves room for one: one is made, the other is told that
    the account has the most it may have, and neither is answered busy.

tests/test_hashes_off_the_loop.py reads the same order in the code.
"""
import asyncio
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from _throwaway_pg import reclaim_stale  # noqa: E402
from app.api import api_server as api  # noqa: E402
from app.core import hash_slots, invitations, security, temp_passcode_policy, vault_attempt_throttle  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.auth_offload import run_offloaded  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.services.auth_service import AuthService  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-hashlock-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
PEPPER = "p" * 48
PASSWORD = "Accept-Passw0rd!123"
POLICY = {"invite_enabled": True, "signup_enabled": True, "email_requirement": "optional",
          "login_identifier": "username", "invite_ttl_hours": 24}
# What the requests hold: an advisory lock, or a transaction id (given to a transaction that writes or locks a row).
# Of the connections somebody opened: the database's own housekeeping (autovacuum) holds a transaction id as well.
HELD = text("""SELECT l.locktype, l.mode, a.state, left(a.query, 90) FROM pg_locks l JOIN pg_stat_activity a USING (pid)
               WHERE a.datname = current_database() AND a.pid <> pg_backend_pid() AND l.granted
               AND a.backend_type = 'client backend' AND l.locktype IN ('advisory', 'transactionid', 'tuple')""")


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
                         "-e", "POSTGRES_DB=hashdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/hashdb"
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
def w(pg_url, monkeypatch):
    """An administrator (root) and a person (ann) with a vault that has a password; one turn at the hashes, free."""
    from app.core import endpoint_permissions, rate_limiter
    engine = create_engine(pg_url, pool_size=8)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    monkeypatch.setattr(api, "_account_policy", lambda db: dict(POLICY))
    monkeypatch.setattr(api, "_invite_pepper", lambda: PEPPER)
    monkeypatch.setattr(api, "_reset_pepper", lambda: PEPPER)
    monkeypatch.setattr(api, "_fire_action_email", lambda *a, **k: None)
    monkeypatch.setattr(api, "_notify_account_change", lambda *a, **k: None)
    monkeypatch.setattr(api, "_guarded_publish_force", lambda *a, **k: True)
    monkeypatch.setattr(api, "_remind_of_ssh_keys", lambda *a, **k: None)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda *a, **kw: (True, 0, 0))
    monkeypatch.setattr(endpoint_permissions, "grant_default_permissions_for_role", lambda *a, **k: [])
    monkeypatch.setattr(vault_attempt_throttle, "over_limit", lambda *a, **k: False)
    monkeypatch.setattr(vault_attempt_throttle, "wrong_password", lambda key, window, given, stored, **k: (
        not security.verify_password(given, stored)))
    monkeypatch.setattr(settings, "plan_max_users", -1)
    _passcodes(monkeypatch, at_most=5)
    vault_password = security.hash_password(PASSWORD)
    turns = hash_slots._Turns(1, None)
    monkeypatch.setattr(hash_slots, "_turns", turns)
    tag = secrets.token_hex(3)
    with factory() as db:
        root = m.User(id=uuid.uuid4(), username=f"root-{tag}", password_hash="x", role=m.RoleEnum.ADMIN,
                      is_active=True, is_locked=False)
        ann = m.User(id=uuid.uuid4(), username=f"ann-{tag}", email=f"ann-{tag}@example.com", password_hash="x",
                     role=m.RoleEnum.USER, is_active=True, is_locked=False)
        db.add_all([root, ann])
        db.flush()
        vault = m.Vault(id=uuid.uuid4(), owner_id=ann.id, name="Plans", type="standard", is_active=True,
                        password_hash=vault_password)
        db.add(vault)
        db.commit()
        made = SimpleNamespace(engine=engine, factory=factory, turns=turns, tag=tag, root=root.id, ann=ann.id,
                               vault=vault.id)
    yield made
    engine.dispose()


EFFECTIVE = temp_passcode_policy.effective_policy


def _passcodes(monkeypatch, at_most):
    """Passcodes for vaults are allowed, and ``at_most`` so many credentials of an account at a time."""
    monkeypatch.setattr(temp_passcode_policy, "effective_policy", lambda raw: {
        **EFFECTIVE(raw), "temp_passcodes_enabled": True, "max_temp_creds_per_user": at_most})


def _raw(endpoint):
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__
    return endpoint


def _req():
    return SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.9"), url=SimpleNamespace(path="/"),
                           method="POST", state=SimpleNamespace())


def _as_root(w, route, **kw):
    with w.factory() as db:
        return run_coroutine(_raw(route)(current_user=db.get(m.User, w.root), db=db, request=_req(), **kw))


def _add_an_account(w):
    return _as_root(w, api.create_user, user_create=api.UserCreate(username=f"new-{w.tag}", password=PASSWORD))


def _edit_an_account(w):
    return _as_root(w, api.update_user, user_id=w.ann, user_update=api.UserUpdate(
        email=f"other-{w.tag}@example.com", password=PASSWORD, storage_quota_gb=1))


def _accept_an_invitation(w):
    token, prefix = invitations.mint_invite()
    with w.factory() as db:
        db.add(m.AccountInvitation(username=f"kim-{w.tag}", email=None, role="admin", token_prefix=prefix,
                                   token_hash=invitations.hash_invite_token(token, PEPPER), created_by=w.root,
                                   expires_at=datetime.utcnow() + timedelta(hours=1)))
        db.commit()
    with w.factory() as db:
        return run_coroutine(api.accept_invite(token=token, payload=api.InviteAccept(password=PASSWORD),
                                               request=_req(), db=db))


def _use_a_reset_link(w):
    with w.factory() as db:
        token = api._add_reset_token(db, db.get(m.User, w.ann), created_by_id=w.root, made_by_other=True,
                                     expires_at=datetime.utcnow() + timedelta(hours=1))
        db.commit()
    with w.factory() as db:
        return run_coroutine(api.do_reset(token=token, body=api.ResetPasswordRequest(new_password=PASSWORD),
                                          request=_req(), db=db))


def _make_a_credential(w):
    with w.factory() as db:
        return AuthService(db).create_temporary_credential(
            user_id=w.ann, vault_access_mode="selected", scope={"pages": ["vaults"], "actions": ["file.view"]},
            selected_vaults=[{"vault_id": str(w.vault), "password": PASSWORD, "issue_passcode": True}])


def _held(w):
    with w.engine.connect() as c:
        return [tuple(r) for r in c.execute(HELD)]


@pytest.mark.parametrize("request_, hashes", [
    (_add_an_account, 1), (_edit_an_account, 1), (_accept_an_invitation, 1), (_use_a_reset_link, 1),
    (_make_a_credential, 3),                             # its own password, the vault's and the passcode
])
def test_a_request_that_comes_for_its_turn_holds_no_lock(w, request_, hashes, monkeypatch):
    held, take = [], hash_slots.turn.__enter__

    def looked_at(turn):
        held.append(_held(w))
        return take(turn)
    monkeypatch.setattr(hash_slots.turn, "__enter__", looked_at)
    request_(w)
    assert held == [[]] * hashes, held


def test_an_account_that_has_the_most_it_may_have_is_told_before_a_vaults_password_is_checked(w, monkeypatch):
    _passcodes(monkeypatch, at_most=1)
    _make_a_credential(w)
    hashes, take = [], hash_slots.turn.__enter__
    monkeypatch.setattr(hash_slots.turn, "__enter__", lambda turn: hashes.append(1) or take(turn))
    with pytest.raises(api.HTTPException) as refused:
        _make_a_credential(w)
    assert refused.value.status_code == 409
    assert len(hashes) == 1                         # the credential's own, made first; not the vault's, nor a passcode


def test_an_administrators_credentials_have_no_such_limit(w, monkeypatch):
    _passcodes(monkeypatch, at_most=1)
    for _ in range(2):
        with w.factory() as db:
            assert AuthService(db).create_temporary_credential(user_id=w.root)["credential"]


def test_two_credentials_of_one_account_at_once_and_room_for_one(w, monkeypatch):
    """Both find room at the start and make their hashes; the last look, in the account's turn, lets one through."""
    _passcodes(monkeypatch, at_most=1)

    async def one():
        """As the route does: the request's turn first, then the credential in a thread on it."""
        taken = hash_slots.take_for_request()
        await taken.__anext__()
        try:
            return await run_offloaded(_make_a_credential, w)
        finally:
            with pytest.raises(StopAsyncIteration):
                await taken.__anext__()

    async def both():
        return await asyncio.gather(one(), one(), return_exceptions=True)

    began = time.monotonic()
    results = run_coroutine(both())
    refused = [r for r in results if isinstance(r, BaseException)]
    assert len(results) == 2 and len(refused) == 1, results
    assert (refused[0].status_code, "maximum of 1 active" in refused[0].detail) == (409, True), refused
    assert time.monotonic() - began < 8
    with w.factory() as db:
        assert db.query(m.TemporaryCredential).filter(m.TemporaryCredential.user_id == w.ann).count() == 1
