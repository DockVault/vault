"""The count of the stored hashes' parameter sets on a real PostgreSQL in a throwaway container (docker): the one
query the start runs (app/core/stand_in_hashes.py, count) reads the head of each stored hash, at most ROW_LIMIT
rows, in batches, and gives the accounts and the temporary credentials each their own stand-ins. SQLite runs the
same query in test_stand_in_hashes.py; only PostgreSQL shows its substring, its limit and its batched read.
"""
import secrets
import shutil
import socket
import subprocess
import time
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import stand_in_hashes as S  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-standins-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
OLD = S.ParameterSet("argon2id", 0x13, 16384, 1, 1)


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
                         "-e", "POSTGRES_DB=standinsdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/standinsdb"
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


@pytest.fixture(autouse=True)
def _fresh():
    S.reset()
    yield
    S.reset()


def _head(params):
    return (f"${params.variant}$v={params.version}$m={params.memory_cost},t={params.time_cost},"
            f"p={params.parallelism}$" + "A" * 22 + "$" + "B" * 43)


def _fill(engine):
    """40 accounts (9 on an earlier setting), one stored hash that is no Argon2 hash, and five temporary
    credentials on the earlier setting; once per module."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    with sessionmaker(bind=engine)() as s:
        if s.query(m.User).count():
            return
        owner = m.User(username="owner", password_hash=_head(S.CURRENT), role=m.RoleEnum.USER)
        s.add(owner)
        for i in range(1, 40):
            s.add(m.User(username=f"u{i}", password_hash=_head(S.CURRENT if i % 4 else OLD), role=m.RoleEnum.USER))
        s.add(m.User(username="not-argon2", password_hash="$2b$12$" + "a" * 53, role=m.RoleEnum.USER))
        s.flush()
        for i in range(5):
            s.add(m.TemporaryCredential(user_id=owner.id, temp_username=f"temp_{i:012x}", credential_hash=_head(OLD),
                                        expires_at=now + timedelta(hours=2), deactivate_at=now + timedelta(hours=1)))
        s.commit()


def test_the_start_counts_each_populations_sets_in_one_bounded_query(engine):
    _fill(engine)
    statements = []

    def seen(conn, cursor, statement, *rest):
        statements.append(" ".join(statement.split()))

    event.listen(engine, "before_cursor_execute", seen)
    try:
        assert S.prepare(sessionmaker(bind=engine)) is True
    finally:
        event.remove(engine, "before_cursor_execute", seen)
    counting = [st for st in statements if "substr(" in st.lower()]
    assert len(counting) == 2 and len(statements) == 2, statements
    for statement in counting:
        assert "LIMIT" in statement.upper() and "ORDER BY" not in statement.upper(), statement
    assert any("users.password_hash" in st for st in counting), counting
    assert any("temporary_credentials.credential_hash" in st for st in counting), counting
    accounts = S.installed(S.ACCOUNTS)
    assert accounts.sets == (OLD, S.CURRENT) and accounts.weights() == {OLD: 9, S.CURRENT: 31}
    temporary = S.installed(S.TEMPORARY_CREDENTIALS)
    assert temporary.sets == (OLD, S.CURRENT) and temporary.weights() == {OLD: 5, S.CURRENT: 1}


def test_the_count_reads_at_most_row_limit_rows(engine, monkeypatch):
    _fill(engine)
    with sessionmaker(bind=engine)() as s:
        assert sum(S.count(s, m.User.password_hash).values()) == 40
        monkeypatch.setattr(S, "ROW_LIMIT", 7)
        # Seven rows read; one of them may be the stored hash that is no Argon2 hash.
        assert sum(S.count(s, m.User.password_hash).values()) in (6, 7)
