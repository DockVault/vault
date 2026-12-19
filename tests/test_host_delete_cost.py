"""What deleting a person with their data costs from the host (python -m app.core.host_operator delete-person
--with-data), on a real PostgreSQL in a throwaway container (docker), with the legal hold's kept tables and their
triggers installed as a deployment's start installs them.

The person holds three vaults of 10,000 files each (in 100 folders a vault, every file's blob on the disk), in a
deployment of 1,000 people. The command runs as a managing operator's tooling runs it, in a process of its own; the
answer must be out within the time a command has (the alarm is at most 14 s, and every action must finish well under
10 s): the deletion of the rows, the records and the directories within DELETE_BUDGET_SECONDS of the command's start
of work, the web app's own loading not counted. Through the ORM's cascades, a file at a time, the rows alone took
about 24 s here; deleted in a few statements (VaultService.delete_vaults_rows_at_once), well under one.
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
VAULTS, FILES, FOLDERS, PEOPLE = 3, 10_000, 100, 1_000
DELETE_BUDGET_SECONDS = 5.0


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
                         "-e", "POSTGRES_DB=deletedb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/deletedb"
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


def _seed(url, storage: Path):
    """root (an administrator), PEOPLE others, and alice with VAULTS vaults of FILES files in FOLDERS folders each;
    every file's blob in its vault's directory. A tenth of the others' files were uploaded by alice into a vault of
    bob's, so the account's deletion clears that column across a large table too."""
    engine = create_engine(url)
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
                  {"v": bobs, "a": alice, "n": FILES})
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
                      {"v": vid, "n": FILES, "o": alice, "d": FOLDERS})
            where = storage / str(vid)
            where.mkdir(parents=True)
            for n in range(FILES):
                (where / f"{n}.bin").write_bytes(b"x")
    engine.dispose()
    return vaults


_DELETE = textwrap.dedent('''
    import json, sys, time
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from app.core import host_operator
    from app.services import vault_service
    times = {{}}
    service = vault_service.VaultService
    real_wait, real_rows, real_dir = (host_operator._wait_for_background_work, service.delete_vaults_rows_at_once,
                                     service.remove_vault_dir)
    def wait(started_before, timeout=None):
        times["answered"] = time.monotonic()
        return real_wait(started_before, timeout)
    def rows(self, vault_ids, actor):
        times["rows"] = time.monotonic()
        return real_rows(self, vault_ids, actor)
    def dirs(self, vault_id):
        times.setdefault("dirs", time.monotonic())
        return real_dir(self, vault_id)
    host_operator._wait_for_background_work = wait
    service.delete_vaults_rows_at_once, service.remove_vault_dir = rows, dirs
    import app.api.api_server  # noqa: F401  -- the web app's loading, not counted
    began = time.monotonic()
    code = host_operator.run(["delete-person", "--with-data", "--username", "alice", "--confirm-username", "alice"])
    sys.stderr.write("TIMES " + json.dumps({{k: round(v - began, 2) for k, v in times.items()}}) + "\\n")
    sys.exit(code)
''')


@pytest.mark.docker
def test_deleting_a_person_with_30000_files_answers_within_the_budget(pg_url, tmp_path):
    storage = tmp_path / "storage"
    vaults = _seed(pg_url, storage)
    code = _DELETE.format(root=str(ROOT), tests=str(ROOT / "tests"))
    env = {**os.environ, "PYTHONUTF8": "1", "DATABASE_URL": pg_url.replace("+psycopg2", ""),
           "FILE_STORAGE_PATH": str(storage)}
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(tmp_path), capture_output=True, text=True, env=env,
                          timeout=600)
    times = json.loads([ln for ln in proc.stderr.splitlines() if ln.startswith("TIMES ")][-1][len("TIMES "):])
    print(f"\nDELETE-PERSON TIMES (s from the start of work): {times}")
    assert proc.returncode == 0, proc.stderr[-3000:]
    answer = json.loads(proc.stdout.strip().splitlines()[-1])
    assert answer == {"ok": True, "account": "alice", "deleted": True, "vaults": VAULTS, "files": VAULTS * FILES,
                      "bytes": VAULTS * FILES * 1000, "dirs_left": 0}
    assert all(not (storage / str(v)).exists() for v in vaults)
    engine = create_engine(pg_url)
    with engine.begin() as c:
        assert c.execute(text("SELECT count(*) FROM files")).scalar() == FILES, "bob's files stay"
        assert c.execute(text("SELECT count(*) FROM files WHERE uploaded_by IS NOT NULL")).scalar() == 0
    engine.dispose()
    # The checks, the rows and the records: from the start of work to the first directory's removal.
    assert times["dirs"] < DELETE_BUDGET_SECONDS, times
    # The directories as well. Removing 30,000 files takes under a second on Linux, the vault's platform, and about
    # ten on Windows' NTFS, where this suite also runs: there the whole is reported, not held to the budget.
    if os.name != "nt":
        assert times["answered"] < DELETE_BUDGET_SECONDS, times
