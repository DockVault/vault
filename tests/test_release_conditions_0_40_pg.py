"""The detect queries kept for the 0.40.0 conditions (tests/_release_conditions_0_40.py), run on a real PostgreSQL in a
throwaway container (docker), with the tables 0.39.1's own models build (app/ at the v0.39.1 tag, in a process of its
own), so a column 0.39.1 lacks fails here rather than in an operator's upgrade. It finds exactly the rows it is about.
test_release_conditions_0_40.py checks it offline.
"""
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _release_conditions_0_40 as rc  # noqa: E402
from _throwaway_pg import reclaim_stale  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-cond040-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)

# Run with the models of the tag, from the tag's own tree: builds every table.
_BUILD = r'''
import os, sys
sys.path.insert(0, os.getcwd())
from sqlalchemy import create_engine
from app.core import models as m
m.Base.metadata.create_all(create_engine(os.environ["CONDITIONS_DATABASE_URL"]))
print("built")
'''


def _source_floor_tree(where):
    """The tag's app/ tree, unpacked under ``where``."""
    git = shutil.which("git")
    if git is None:
        pytest.skip("git is not available")
    archive = subprocess.run([git, "archive", "--format=tar", f"v{rc.SOURCE_FLOOR}", "app"], cwd=ROOT,
                             capture_output=True, timeout=120)
    if archive.returncode != 0:
        pytest.fail(f"cannot read v{rc.SOURCE_FLOOR}; these tests need the release tags (a full clone with tags)")
    tree = where / f"v{rc.SOURCE_FLOOR}"
    tree.mkdir()
    with tempfile.TemporaryFile() as raw:
        raw.write(archive.stdout)
        raw.seek(0)
        with tarfile.open(fileobj=raw) as tar:
            tar.extractall(tree, filter="data")
    return tree


@pytest.fixture(scope="module")
def engine(tmp_path_factory):
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    where = tmp_path_factory.mktemp("conditions_0_40")
    tree = _source_floor_tree(where)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=conditionsdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/conditionsdb"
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
        script = where / "build.py"
        script.write_text(_BUILD, encoding="utf-8")
        done = subprocess.run([sys.executable, "-I", str(script)], cwd=tree, capture_output=True,
                              text=True, timeout=300, env={**os.environ, "CONDITIONS_DATABASE_URL": url})
        assert done.returncode == 0 and done.stdout.strip().endswith("built"), done.stderr[-2000:]
        yield made
    finally:
        if made is not None:
            made.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _found(engine):
    with engine.begin() as c:
        return {cid: [r._asdict() for r in c.execute(text(sql))] for cid, sql in rc.DETECT.items()}


def _requirement(engine, key, version):
    with engine.begin() as c:
        c.execute(text("INSERT INTO data_requirements (key, requires_at_least, reason, since) "
                       "VALUES (:key, :version, 'x', now())"), {"key": key, "version": version})


def test_the_tables_are_0_39_1s(engine):
    with engine.begin() as c:
        names = {r[0] for r in c.execute(text(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"))}
        columns = {r[0] for r in c.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'users'"))}
    assert "data_requirements" in names and "rooms" not in names and "chat_messages" not in names
    assert "admin_run_id" in columns and "room_guest" not in columns


def test_the_query_finds_the_three_rows_and_no_other(engine):
    """Nothing on a database just upgraded, nor for the rows of earlier releases; each of 0.40.0's rows by itself and
    all together, in the order the query gives. Mutation: a key misspelt or left out of the query: caught."""
    (cid,) = rc.BLOCKS_ROLLBACK
    assert all(rows == [] for rows in _found(engine).values())
    _requirement(engine, "legal-holds", "0.34.0")
    _requirement(engine, "run-administrators", "0.39.0")
    assert all(rows == [] for rows in _found(engine).values())
    _requirement(engine, "secure-rooms", "0.40.0")
    assert [(r["key"], r["requires_at_least"]) for r in _found(engine)[cid]] == [("secure-rooms", "0.40.0")]
    _requirement(engine, "people-from-outside-narrowed", "0.40.0")
    assert [r["key"] for r in _found(engine)[cid]] == ["people-from-outside-narrowed", "secure-rooms"]
    _requirement(engine, "cases-asking-for-chats", "0.40.0")
    assert [r["key"] for r in _found(engine)[cid]] == [
        "cases-asking-for-chats", "people-from-outside-narrowed", "secure-rooms"]
    assert all(r["reason"] == "x" and r["since"] is not None for r in _found(engine)[cid])


def test_the_administrators_query_finds_those_with_no_app_in_use_and_only_on_demand(engine):
    """An administrator and a person who manages users with no authenticator in use are listed, where the administration
    is on demand; one who holds it, one who is inactive, a run's temporary administrator and a person are not.
    Mutation: any one of the query's conditions left out: caught."""
    cid = "administrators-without-an-authenticator-app"
    people = {"ada": "ADMIN", "held": "ADMIN", "begun": "ADMIN", "gone": "ADMIN", "run-admin": "ADMIN",
              "manager": "USER", "person": "USER"}
    with engine.begin() as c:
        ids = {}
        for name, role in people.items():
            ids[name] = c.execute(text(
                "INSERT INTO users (id, username, email, password_hash, role, is_active, admin_run_id) VALUES "
                "(gen_random_uuid(), :name, :email, 'x', CAST(:role AS roleenum), :active, :run) RETURNING id"),
                {"name": name, "email": f"{name}@example.com", "role": role, "active": name != "gone",
                 "run": "a" * 32 if name == "run-admin" else None}).scalar_one()
        for name, status in (("held", "active"), ("begun", "unconfirmed")):
            c.execute(text("INSERT INTO second_factor_enrollments (id, user_id, method, status) VALUES "
                           "(gen_random_uuid(), :u, 'totp', :s)"), {"u": ids[name], "s": status})
        c.execute(text("INSERT INTO user_endpoint_permissions (id, user_id, endpoint_group) VALUES "
                       "(gen_random_uuid(), :u, 'USER_MANAGE')"), {"u": ids["manager"]})
    assert _found(engine)[cid] == []
    _requirement(engine, "admin-surface-on-demand", "0.37.0")
    assert [r["username"] for r in _found(engine)[cid]] == ["ada", "begun", "manager"]
