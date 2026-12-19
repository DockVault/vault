"""The fold a sign-in compares names by, on a real PostgreSQL in a throwaway container (docker), as the deployment runs
it. PostgreSQL's lower() takes a name with a capital I with a dot above, or a capital sharp s, for the name with the
small letter, where Python's lower() does not, or not the same way; and Python's lower() writes a final sigma where
PostgreSQL's does not. A sign-in matches only the letters A to Z in another case (app/core/username_identity.py
folded), so the lookup and the count of a name that is no account agree whatever the two folds say. The offline tests
(tests/test_usernames_in_any_case_at_sign_in.py) fold as this database does (_pg_lower); this checks that they do,
and the lookups on the database itself.
"""
import secrets
import shutil
import socket
import subprocess
import time

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.email_identity import find_user_by_email_as_typed  # noqa: E402
from app.core.username_identity import find_user_by_username, same_username  # noqa: E402
from test_usernames_in_any_case_at_sign_in import OUTSIDE_A_TO_Z, _pg_lower  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-namefold-" + secrets.token_hex(4)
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
                         "-e", "POSTGRES_DB=namefolddb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/namefolddb"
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
        m.User.__table__.create(made)
        yield made
    finally:
        if made is not None:
            made.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def test_the_offline_tests_fold_as_this_database_does(engine):
    words = {w for stored, other, *_ in OUTSIDE_A_TO_Z.values() for w in (stored, other)}
    words |= {"\u0130", "\u1e9e", "\u03a3", "Bob", "CAROL@EXAMPLE.TEST"}
    with engine.connect() as c:
        for word in sorted(words):
            assert c.execute(text("SELECT lower(:w)"), {"w": word}).scalar() == _pg_lower(word), word


def test_a_sign_in_matches_only_the_letters_a_to_z_in_another_case(engine):
    """Each name with a letter outside A to Z in another case reaches no account, though the database's fold takes
    some of them for the account's name; the same name with its letters A to Z in another case reaches it."""
    with sessionmaker(bind=engine)() as s:
        made = {}
        for letters, (stored, _other, method, _db, _py) in OUTSIDE_A_TO_Z.items():
            name, email = (stored, None) if method == "username" else ("holder-" + secrets.token_hex(3), stored)
            user = m.User(username=name, email=email, password_hash="unused", role=m.RoleEnum.USER)
            s.add(user)
            s.flush()
            made[letters] = user.id
        s.commit()
        for letters, (stored, other, method, the_database_folds, _py) in OUTSIDE_A_TO_Z.items():
            find = find_user_by_username if method == "username" else find_user_by_email_as_typed
            column = m.User.username if method == "username" else m.User.email
            assert (s.query(m.User).filter(same_username(column, other)).count() == 1) is the_database_folds, letters
            assert find(s, other) is None, letters
            assert find(s, stored).id == made[letters], letters
            ascii_case = "".join(c.upper() if c.isascii() else c for c in stored)
            assert find(s, ascii_case).id == made[letters], letters
