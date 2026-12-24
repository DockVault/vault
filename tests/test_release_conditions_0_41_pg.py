"""The detect queries kept for the 0.41.0 conditions (tests/_release_conditions_0_41.py), run on a real PostgreSQL in a
throwaway container (docker), with the tables 0.40.0's own models build (app/ at the v0.40.0 tag, in a process of its
own): update asks them before the new version has run, so a table or column 0.40.0 lacks fails here rather than in an
operator's upgrade. Each finds exactly the row it is about. test_release_conditions_0_41.py checks them offline.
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

import _release_conditions_0_41 as rc  # noqa: E402
from _throwaway_pg import reclaim_stale  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-cond041-" + secrets.token_hex(4)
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
    where = tmp_path_factory.mktemp("conditions_0_41")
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


def test_the_tables_are_0_40_0s(engine):
    with engine.begin() as c:
        names = {r[0] for r in c.execute(text(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"))}
        columns = {r[0] for r in c.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'users'"))}
    assert "data_requirements" in names and "rooms" in names
    assert not {"person_photos", "person_details", "chat_group_invites", "key_wraps"} & names
    assert "room_guest" in columns and "group_addable_by" not in columns


def test_each_query_finds_its_own_row_and_no_other(engine):
    """Nothing on a database about to be upgraded, nor for the rows of earlier releases or of the release after; each
    of 0.41.0's rows by its own condition alone. Mutation: a key misspelt in a query, or the two queries swapped:
    caught."""
    assert all(rows == [] for rows in _found(engine).values())
    for key, version in (("secure-rooms", "0.40.0"), ("run-administrators", "0.39.0"), ("legal-holds", "0.34.0"),
                         ("older-releases-refuse-version-3-wraps", "0.41.1"),
                         ("older-releases-refuse-pq-only-vaults", "0.41.1")):
        _requirement(engine, key, version)
    assert all(rows == [] for rows in _found(engine).values())
    inserted = []
    for key in rc.ROW_KEYS:
        _requirement(engine, key, rc.INTO)
        inserted.append(key)
        assert {cid: [(r["key"], r["requires_at_least"]) for r in rows] for cid, rows in _found(engine).items()} == {
            cid: [(k, rc.INTO) for k in inserted if rc.ROW_CONDITION[k] == cid] for cid in rc.DETECT}, key
    assert {cid for cid, rows in _found(engine).items() if rows} == rc.BLOCKS_ROLLBACK
    assert all(r["reason"] == "x" and r["since"] is not None for rows in _found(engine).values() for r in rows)
