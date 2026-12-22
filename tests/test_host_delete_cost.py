"""What deleting a person with their data costs from the host (python -m app.core.host_operator delete-person
--with-data), on a real PostgreSQL in a throwaway container (docker), with the legal hold's kept tables and their
triggers installed as a deployment's start installs them.

A managing operator's tooling runs the command with an alarm of at most 14 s, and a person may hold tens of thousands
of files. Seconds say more of the machine than of the code, so none are judged here (they are printed). The same
person is deleted twice, with FEW and with MANY files in each of three vaults, and what is counted is what makes the
time grow: the statements the command sends, the rows it is handed and the locks it holds, which do not depend on how
many files there are; the blocks PostgreSQL reads, a few for each file; and each file removed once. Through the ORM's
cascades, a file at a time, the command sent a statement for each file and was handed every row, which took 24 s for
30,000 files; in a few statements (VaultService.delete_vaults_rows_at_once), under one.
"""
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-hostdelete-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
VAULTS, FOLDERS, PEOPLE = 3, 100, 1_000
#: The files of each vault in the two deployments that are compared.
FEW, MANY = 500, 2_000
#: The blocks PostgreSQL may read for one file more: its row, its index entries, the upload it came by, and a look by
#: index into each table that may name it. It was 28 when this was written, on every run. A table read through once for
#: every file, which a missing index does, is hundreds.
BLOCKS_A_FILE = 60


@pytest.fixture(scope="module")
def postgres():
    """The address of a PostgreSQL, up to the database's name, with a database `vault` as a deployment's start leaves
    it, to make others from. Nothing runs in it but the test: its own clean-up (autovacuum) would read blocks too."""
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=vault", "-p", f"{port}:5432", "postgres:15-alpine", "-c", "autovacuum=off"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/"
    try:
        last = None
        for _ in range(45):
            try:
                engine = create_engine(url + "vault")
                with engine.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        m.Base.metadata.create_all(engine)
        from app.core import data_requirements, kept_chats, kept_tables, one_at_a_time
        with sessionmaker(bind=engine)() as db:
            kept_tables.install(db)
            kept_chats.install(db)          # the files' trigger reads the chats' kept table, as the start installs both
            db.commit()
        one_at_a_time.mark_ready(data_requirements.running_version(), engine=engine)    # the vault's start is done
        engine.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _seed(engine, storage: Path, files: int):
    """root (an administrator), PEOPLE others, and alice with VAULTS vaults of ``files`` files in FOLDERS folders each;
    every file's blob in its vault's directory, and the upload it came by. As many files are in a vault of bob's, and
    alice uploaded a tenth of them, so the account's deletion clears that column across a table that grows too."""
    with engine.begin() as c:
        c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, sessions_ended, "
                       "sftp_enabled, sftp_password_auth) SELECT gen_random_uuid(), name, 'x', role::roleenum, true, "
                       "false, 0, true, true FROM (VALUES ('root', 'ADMIN'), ('alice', 'USER'), ('bob', 'USER')) "
                       "AS p(name, role)"))
        c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, sessions_ended, "
                       "sftp_enabled, sftp_password_auth) SELECT gen_random_uuid(), 'p' || n, 'x', 'USER', true, "
                       "false, 0, true, true FROM generate_series(1, :n) AS n"), {"n": PEOPLE})
        alice = c.execute(text("SELECT id FROM users WHERE username = 'alice'")).scalar()
        bob = c.execute(text("SELECT id FROM users WHERE username = 'bob'")).scalar()
        bobs = c.execute(text("INSERT INTO vaults (id, owner_id, name, type, size_limit, total_size_bytes, file_count, "
                              "team_key_version, dek_version, is_active) VALUES (gen_random_uuid(), :o, 'B', "
                              "'standard', 1000000000, 0, 0, 1, 1, true) RETURNING id"), {"o": bob}).scalar()
        c.execute(text("INSERT INTO files (id, vault_id, name, original_name, size_bytes, storage_path, uploaded_by, "
                       "modified_by) SELECT gen_random_uuid(), :v, 'b' || n, 'b' || n, 10, 'b/' || n, "
                       "CASE WHEN n % 10 = 0 THEN CAST(:a AS uuid) END, NULL FROM generate_series(1, :n) AS n"),
                  {"v": bobs, "a": alice, "n": files})
        vaults = []
        for i in range(VAULTS):
            vid = c.execute(text("INSERT INTO vaults (id, owner_id, name, type, size_limit, total_size_bytes, "
                                 "file_count, team_key_version, dek_version, is_active) VALUES (gen_random_uuid(), :o, "
                                 ":n, 'standard', 10000000000, 0, 0, 1, 1, true) RETURNING id"),
                            {"o": alice, "n": f"v{i}"}).scalar()
            vaults.append(vid)
            c.execute(text("INSERT INTO folders (id, vault_id, name) SELECT gen_random_uuid(), :v, 'd' || n "
                           "FROM generate_series(1, :n) AS n"), {"v": vid, "n": FOLDERS})
            c.execute(text("INSERT INTO files (id, vault_id, folder_id, name, original_name, size_bytes, storage_path, "
                           "uploaded_by) SELECT gen_random_uuid(), :v, f.id, 'f' || n, 'f' || n, 1000, "
                           "'blob/' || n, :o FROM generate_series(1, :n) AS n JOIN LATERAL (SELECT id FROM folders "
                           "WHERE vault_id = :v ORDER BY id OFFSET (n % :d) LIMIT 1) f ON true"),
                      {"v": vid, "n": files, "o": alice, "d": FOLDERS})
            where = storage / str(vid)
            where.mkdir(parents=True)
            for n in range(files):
                (where / f"{n}.bin").write_bytes(b"x")
        # The upload each file came by, finished: a file's deletion looks for it.
        c.execute(text("INSERT INTO chunked_upload_sessions (id, vault_id, user_id, total_size, total_chunks, "
                       "expires_at, status, file_id) SELECT gen_random_uuid(), vault_id, :o, size_bytes, 1, now(), "
                       "'completed', id FROM files"), {"o": bob})
        c.execute(text("ANALYZE"))      # as a running deployment's own clean-up keeps the planner's numbers
    return vaults


_DELETE = textwrap.dedent('''
    import json, os, sys, time
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from sqlalchemy import event
    from sqlalchemy.engine import Engine
    from app.core import host_operator
    import app.api.api_server  # noqa: F401  -- the web app's loading, not counted
    counted = dict(statements=0, rows=0, locks=0, removed=0, other_disk_work=0)
    storage = os.environ["FILE_STORAGE_PATH"]

    @event.listens_for(Engine, "before_cursor_execute")
    def sent(conn, cursor, statement, parameters, context, executemany):
        counted["statements"] += len(parameters) if executemany else 1      # a file at a time is many in one call

    @event.listens_for(Engine, "after_cursor_execute")
    def handed_back(conn, cursor, statement, parameters, context, executemany):
        counted["rows"] += cursor.rowcount if cursor.description else 0

    @event.listens_for(Engine, "commit")
    def held(conn):
        with conn.connection.cursor() as cursor:
            cursor.execute("SELECT count(*) FROM pg_locks WHERE pid = pg_backend_pid()")
            counted["locks"] = max(counted["locks"], cursor.fetchone()[0])

    def on_the_disk(what, args):
        if what in ("open", "os.remove", "os.rmdir", "os.scandir", "os.listdir", "os.rename", "os.mkdir"):
            # By its path; or by its name in a directory that is open, or as that directory (rmtree does both).
            if str(args[0]).startswith(storage) or (what in ("os.remove", "os.rmdir") and args[1] != -1) or (
                    what in ("os.scandir", "os.listdir") and isinstance(args[0], int)):
                counted["removed" if what == "os.remove" else "other_disk_work"] += 1

    sys.addaudithook(on_the_disk)
    began = time.monotonic()
    code = host_operator.run(["delete-person", "--with-data", "--username", "alice", "--confirm-username", "alice"])
    sys.stderr.write("COUNTED " + json.dumps(dict(counted, seconds=round(time.monotonic() - began, 2))) + "\\n")
    sys.exit(code)
''')


def _blocks(server, database: str) -> int:
    """The blocks PostgreSQL has read for ``database``, from its memory or the disk, once every connection to it is
    over: a connection's numbers are added as it ends."""
    for _ in range(100):
        with server.begin() as c:
            still, blocks = c.execute(text(
                "SELECT (SELECT count(*) FROM pg_stat_activity WHERE datname = :d), blks_hit + blks_read "
                "FROM pg_stat_database WHERE datname = :d"), {"d": database}).one()
        if not still:
            return blocks
        time.sleep(0.1)
    raise AssertionError(f"a connection to {database} stays open")


def _deletion(postgres: str, folder: Path, files: int) -> dict:
    """Delete alice in a deployment of its own, with ``files`` files in each vault; what it cost."""
    database, storage = f"with_{files}", folder / f"with_{files}"
    server = create_engine(postgres + "postgres")
    with server.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.execute(text(f"CREATE DATABASE {database} TEMPLATE vault"))
    engine = create_engine(postgres + database)
    vaults = _seed(engine, storage, files)
    engine.dispose()
    before = _blocks(server, database)
    env = {**os.environ, "PYTHONUTF8": "1", "DATABASE_URL": (postgres + database).replace("+psycopg2", ""),
           "FILE_STORAGE_PATH": str(storage)}
    proc = subprocess.run([sys.executable, "-c", _DELETE.format(root=str(ROOT), tests=str(ROOT / "tests"))],
                          cwd=str(folder), capture_output=True, text=True, env=env, timeout=600)
    assert proc.returncode == 0, proc.stderr[-3000:]
    cost = json.loads([ln for ln in proc.stderr.splitlines() if ln.startswith("COUNTED ")][-1][len("COUNTED "):])
    cost["blocks"] = _blocks(server, database) - before
    server.dispose()
    print(f"\nDELETE-PERSON, {VAULTS} vaults of {files} files: {cost}")

    answer = json.loads(proc.stdout.strip().splitlines()[-1])
    assert answer == {"ok": True, "account": "alice", "deleted": True, "vaults": VAULTS, "files": VAULTS * files,
                      "bytes": VAULTS * files * 1000, "dirs_left": 0}
    assert all(not (storage / str(v)).exists() for v in vaults)
    with engine.begin() as c:
        assert c.execute(text("SELECT count(*) FROM files")).scalar() == files, "bob's files stay"
        assert c.execute(text("SELECT count(*) FROM files WHERE uploaded_by IS NOT NULL")).scalar() == 0
    engine.dispose()
    return cost


@pytest.mark.docker
def test_deleting_a_person_costs_no_more_for_each_file_they_hold(postgres, tmp_path):
    few, many = _deletion(postgres, tmp_path, FEW), _deletion(postgres, tmp_path, MANY)
    # What crosses between the command and the database, and what it keeps from others meanwhile.
    for what in ("statements", "rows", "locks"):
        assert 0 < many[what] == few[what], (what, few, many)
    # The database's own work for each file more. As many are bob's, a tenth of them uploaded by alice.
    a_file = (many["blocks"] - few["blocks"]) / (VAULTS * (MANY - FEW))
    assert 1 < a_file < BLOCKS_A_FILE, (a_file, few, many)
    # On the disk: each file removed once, and none of them opened or moved before.
    assert (few["removed"], many["removed"]) == (VAULTS * FEW, VAULTS * MANY)
    assert 0 < many["other_disk_work"] == few["other_disk_work"], (few, many)
