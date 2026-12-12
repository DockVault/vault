"""An account's password hashed again at a web sign-in, on a real PostgreSQL in a throwaway container (docker).

On PostgreSQL an error in a statement aborts the whole transaction unless the savepoint around it is rolled back,
so these show what SQLite cannot: the new hash commits with the sign-in's session, and a new hash the database
itself refuses (a trigger here) is undone alone, in its savepoint, while the sign-in commits. The rest of the
rehash's guarantees run on SQLite in test_password_rehash.py.
"""
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from datetime import datetime

import pytest
from argon2 import PasswordHasher, Type, extract_parameters
from argon2.low_level import hash_secret
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import models as m  # noqa: E402
from app.services import auth_service as A  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-rehash-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
PASSWORD = "right-password-123"
HOME = "198.51.100.10"
CREATED = datetime(2026, 1, 2, 3, 4, 5)
# t=2, m=65536, p=4: a cost of 131,072, below the hasher's 196,608.
LOWER = hash_secret(PASSWORD.encode(), b"lower-salt-01234", time_cost=2, memory_cost=65536, parallelism=4,
                    hash_len=32, type=Type.ID).decode()

REFUSE = """
CREATE OR REPLACE FUNCTION refuse_a_new_hash() RETURNS trigger AS $$
BEGIN
    IF NEW.password_hash IS DISTINCT FROM OLD.password_hash AND NEW.username LIKE 'refused-%' THEN
        RAISE EXCEPTION 'the hash could not be written';
    END IF;
    RETURN NEW;
END $$ LANGUAGE plpgsql;
CREATE TRIGGER refuse_a_new_hash BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION refuse_a_new_hash();
"""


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
                         "-e", "POSTGRES_DB=rehashdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/rehashdb"
    made = None
    try:
        last = None
        for _ in range(45):
            try:
                made = create_engine(url)
                with made.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as error:  # noqa: BLE001
                last = error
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
def Session(engine, monkeypatch):
    monkeypatch.setattr(A, "_best_effort_cache", lambda code, op: None)   # no session cache here
    return sessionmaker(bind=engine, autocommit=False, autoflush=False)


def _account(Session, name):
    with Session() as s:
        user = m.User(id=uuid.uuid4(), username=name, email=f"{name}@example.test", password_hash=LOWER,
                      role=m.RoleEnum.USER, is_active=True, created_at=CREATED, updated_at=CREATED)
        s.add(user)
        s.commit()
        return user.id


def _sign_in(Session, name):
    s = Session()
    try:
        svc = A.AuthService(s)
        svc._check_rate_limit = lambda *a, **k: None
        user, token = svc.authenticate_user(name, PASSWORD, HOME)
        return ["signed-in", str(user.id), len(token)]
    finally:
        s.close()


def _held(Session, account):
    with Session() as s:
        user = s.get(m.User, account)
        sessions = s.query(m.ActiveSession).filter(m.ActiveSession.user_id == account).count()
        return user.password_hash, user.last_login is not None, sessions


def test_a_lower_cost_hash_is_hashed_again_once_with_the_sign_ins_session(Session):
    name = "lower-" + secrets.token_hex(4)
    account = _account(Session, name)
    assert _sign_in(Session, name) == ["signed-in", str(account), 43]
    new, signed_in, sessions = _held(Session, account)
    assert new != LOWER and signed_in and sessions == 1
    made = extract_parameters(new)
    assert (made.type, made.time_cost, made.memory_cost, made.parallelism) == (Type.ID, 3, 65536, 4)
    assert PasswordHasher().verify(new, PASSWORD)
    assert _sign_in(Session, name)[0] == "signed-in"
    assert _held(Session, account)[0] == new


def test_a_new_hash_the_database_refuses_is_undone_alone_and_the_sign_in_commits(Session, engine, capsys):
    name = "refused-" + secrets.token_hex(4)
    account = _account(Session, name)
    with engine.begin() as c:
        c.execute(text(REFUSE))
    try:
        assert _sign_in(Session, name) == ["signed-in", str(account), 43]
    finally:
        with engine.begin() as c:
            c.execute(text("DROP TRIGGER refuse_a_new_hash ON users; DROP FUNCTION refuse_a_new_hash();"))
    assert _held(Session, account) == (LOWER, True, 1)
    assert f"event password.rehash-failed user={account} err=" in capsys.readouterr().out
    assert _sign_in(Session, name)[0] == "signed-in"
    new = _held(Session, account)[0]
    assert new != LOWER and PasswordHasher().verify(new, PASSWORD)
