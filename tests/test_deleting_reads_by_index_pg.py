"""What names a file, a folder or an account is found by an index when that is deleted.

A foreign key makes PostgreSQL look for the rows that name a row being deleted, once for each. Where the column has no
index, it reads the whole table through every time: a vault of 2,000 files was deleted by reading every share and every
public link of the deployment 2,000 times, and an account by reading every file twice and every chat message once. The
columns' indexes are declared with the tables (app/core/models.py), which gives them to a new database, and built after
the start in one that has the tables already (app/core/background_maintenance.py).

The first tests read the declarations. The others need docker: a real PostgreSQL, whose own counts say how many rows
it read by going through a table.
"""
import json
import secrets
import shutil
import socket
import subprocess
import time
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateIndex

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.api import api_server as api  # noqa: E402
from app.core import background_maintenance as bm  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

_PG_NAME = "dvhx-pg-deleteindex-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
#: What is deleted, and how many shares and public links name other files and folders meanwhile. The files that stay
#: and the messages name PEOPLE others than the account that is deleted.
FILES, FOLDERS, NAMED, MESSAGES, PEOPLE = 2_000, 500, 10_000, 5_000, 200
TARGETS = {"idx_share_target_file": "shares", "idx_share_target_folder": "shares",
           "idx_public_link_target_file": "public_links", "idx_public_link_target_folder": "public_links",
           "idx_file_uploaded_by": "files", "idx_file_modified_by": "files",
           "idx_chat_message_sender": "chat_messages", "idx_share_claim_user": "share_claims",
           # Not for a deletion, but made in the same way: what a folder is listed by (the last test).
           "idx_file_vault_folder": "files"}
#: What is read through without the indexes: a table for every file and every folder, and once for each column that
#: may name an account.
ITEMS_WITHOUT = {"shares": (FILES + FOLDERS) * NAMED, "public_links": (FILES + FOLDERS) * NAMED}
ACCOUNT_WITHOUT = {"files": 2 * (2 * FILES), "chat_messages": MESSAGES, "share_claims": NAMED}


def _declared(name: str) -> str:
    """The statement a new database gets the index ``name`` by."""
    (index,) = [ix for ix in m.Base.metadata.tables[TARGETS[name]].indexes if ix.name == name]
    return str(CreateIndex(index).compile(dialect=postgresql.dialect()))


def _found_by_an_index(column) -> bool:
    """Whether an index of its table starts with ``column``, and leaves out no row that has it set."""
    table = column.table
    if list(table.primary_key.columns)[:1] == [column]:
        return True
    if any(list(c.columns)[:1] == [column] for c in table.constraints if type(c).__name__ == "UniqueConstraint"):
        return True
    for index in table.indexes:
        only = index.dialect_options["postgresql"]["where"]
        if list(index.columns)[:1] == [column] and (only is None or str(only) == f"{column.name} IS NOT NULL"):
            return True
    return False


def test_every_column_that_names_a_file_or_a_folder_has_an_index():
    naming = [fk.parent for table in m.Base.metadata.tables.values() for fk in table.foreign_keys
              if fk.target_fullname in ("files.id", "folders.id")]
    assert len(naming) >= 10, "the foreign keys are found"
    assert [str(column) for column in naming if not _found_by_an_index(column)] == []


@pytest.mark.parametrize("table", ["files", "chat_messages"])
def test_every_foreign_key_of_the_largest_tables_has_an_index(table):
    """Whatever it names, one deletion of that would read the largest tables of a deployment through."""
    columns = [fk.parent for fk in m.Base.metadata.tables[table].foreign_keys]
    assert len(columns) >= 2, "the foreign keys are found"
    assert [str(column) for column in columns if not _found_by_an_index(column)] == []


@pytest.mark.parametrize("name", sorted(TARGETS))
def test_an_older_database_gets_the_index_a_new_one_has(name):
    (step,) = [s for s in bm.STEPS if s.name == name]
    assert step.kind == bm.CREATE_INDEX
    assert step.sql == _declared(name).replace("CREATE INDEX ", "CREATE INDEX CONCURRENTLY IF NOT EXISTS ", 1)


# ------------------------------------------------------------------------------------------- on a real PostgreSQL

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
                         "-e", "POSTGRES_DB=vault", "-p", f"{port}:5432", "postgres:15-alpine", "-c", "autovacuum=off"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    try:
        eng, last = create_engine(f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/vault"), None
        for _ in range(45):
            try:
                with eng.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        m.Base.metadata.create_all(eng)
        _seed(eng)
        yield eng
        eng.dispose()
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _seed(engine):
    """Vault A with FILES files and FOLDERS folders that nothing names; vault B with as many, which NAMED shares and
    NAMED public links name, one half a file and the other a folder. `nobody` is an account that nothing names."""
    tag = uuid.uuid4()
    with engine.begin() as c:
        c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, sessions_ended, "
                       "sftp_enabled, sftp_password_auth) SELECT md5(name)::uuid, name, 'x', 'USER', true, false, 0, "
                       "true, true FROM (SELECT 'u' UNION ALL SELECT 'nobody' UNION ALL "
                       "SELECT 'p' || n FROM generate_series(0, :n - 1) AS n) AS u(name)"), {"n": PEOPLE})
        c.execute(m.ShareTag.__table__.insert().values(id=tag, name="T"))
        for vault in "AB":
            c.execute(text("INSERT INTO vaults (id, owner_id, name, type, size_limit, total_size_bytes, file_count, "
                           "team_key_version, dek_version, is_active) VALUES (md5(:v)::uuid, md5('u')::uuid, :v, "
                           "'standard', 1000000000, 0, 0, 1, 1, true)"), {"v": vault})
            c.execute(text("INSERT INTO folders (id, vault_id, name) SELECT md5(:v || 'd' || n)::uuid, md5(:v)::uuid, "
                           "'d' || n FROM generate_series(0, :n - 1) AS n"), {"v": vault, "n": FOLDERS})
            c.execute(text("INSERT INTO files (id, vault_id, name, original_name, size_bytes, storage_path, "
                           "uploaded_by, modified_by) SELECT md5(:v || 'f' || n)::uuid, md5(:v)::uuid, 'f' || n, "
                           "'f' || n, 10, :v || n, md5('p' || n % :p)::uuid, md5('p' || n % :p)::uuid "
                           "FROM generate_series(0, :n - 1) AS n"), {"v": vault, "n": FILES, "p": PEOPLE})
        named = {"n": NAMED, "f": FILES, "d": FOLDERS}
        target = ("CASE WHEN n % 2 = 0 THEN 'file' ELSE 'folder' END, "
                  "CASE WHEN n % 2 = 0 THEN md5('Bf' || n % :f)::uuid END, "
                  "CASE WHEN n % 2 = 1 THEN md5('Bd' || n % :d)::uuid END")
        c.execute(text("INSERT INTO shares (id, creator_id, vault_id, tag_id, target_type, target_file_id, "
                       "target_folder_id, claim_audience, audience_user_ids, audience_department_ids, expires_at, "
                       "view_only, status) SELECT gen_random_uuid(), md5('u')::uuid, md5('B')::uuid, :t, "
                       f"{target}, 'users', '[]', '[]', now(), false, 'active' "
                       "FROM generate_series(1, :n) AS n"), {**named, "t": tag})
        c.execute(text("INSERT INTO share_claims (id, share_id, user_id, download_count, preview_count, revoked) "
                       "SELECT gen_random_uuid(), id, md5('p' || row_number() OVER () % :p)::uuid, 0, 0, false "
                       "FROM shares"), {"p": PEOPLE})
        c.execute(text("INSERT INTO public_links (id, owner_id, token_hash, token_len, vault_id, target_type, "
                       "target_file_id, target_folder_id, secret_kind, use_count, download_count, bytes_served, "
                       "revoked, created_at) SELECT gen_random_uuid(), md5('u')::uuid, md5('l' || n), 22, "
                       "md5('B')::uuid, "
                       f"{target}, 'none', 0, 0, 0, false, now() FROM generate_series(1, :n) AS n"), named)
        c.execute(text("INSERT INTO chat_conversations (id, kind, created_at, last_seq) "
                       "VALUES (md5('c')::uuid, 'group', now(), 0)"))
        c.execute(text("INSERT INTO chat_messages (id, conversation_id, sender_id, kind, enc_body, client_id, "
                       "created_at) SELECT gen_random_uuid(), md5('c')::uuid, md5('p' || n % :p)::uuid, 'text', 'x', "
                       "'i' || n, now() FROM generate_series(1, :n) AS n"), {"n": MESSAGES, "p": PEOPLE})
        c.execute(text("ANALYZE"))      # as a running deployment's own clean-up keeps the planner's numbers


def _read_through(engine) -> dict:
    """The rows PostgreSQL has read by going through each table from its first row, once the other connections are
    over: a connection's numbers are added as it ends."""
    engine.dispose()
    for _ in range(100):
        with engine.connect() as c:
            if not c.execute(text("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                                  "AND pid <> pg_backend_pid()")).scalar():
                return dict(tuple(r) for r in c.execute(text(
                    "SELECT relname, seq_tup_read FROM pg_stat_user_tables")))
        time.sleep(0.1)
    raise AssertionError("a connection stays open")


def _indexes(engine) -> dict:
    with engine.connect() as c:
        return dict(tuple(r) for r in c.execute(text(
            "SELECT x.indexname, x.indexdef FROM pg_indexes x JOIN pg_class c ON c.relname = x.indexname "
            "JOIN pg_index i ON i.indexrelid = c.oid WHERE i.indisvalid AND x.indexname = ANY (:n)"),
            {"n": list(TARGETS)}))


def _deleting(engine, tables, *deletions) -> dict:
    """Delete, and take it back; the rows of each of ``tables`` read through meanwhile."""
    before = _read_through(engine)
    with engine.connect() as c:
        trans = c.begin()
        for sql, rows in deletions:
            assert c.execute(text(sql)).rowcount == rows
        trans.rollback()
    after = _read_through(engine)
    return {table: after[table] - before[table] for table in tables}


def _deleting_items(engine) -> dict:
    return _deleting(engine, ITEMS_WITHOUT, ("DELETE FROM files WHERE vault_id = md5('A')::uuid", FILES),
                     ("DELETE FROM folders WHERE vault_id = md5('A')::uuid", FOLDERS))


def _deleting_an_account(engine) -> dict:
    return _deleting(engine, ACCOUNT_WITHOUT, ("DELETE FROM users WHERE username = 'nobody'", 1))


@pytest.mark.docker
def test_deleting_files_and_folders_reads_no_table_through(engine):
    assert _deleting_items(engine) == dict.fromkeys(ITEMS_WITHOUT, 0)


@pytest.mark.docker
def test_deleting_an_account_reads_neither_every_file_nor_every_message_or_claim(engine):
    assert _deleting_an_account(engine) == dict.fromkeys(ACCOUNT_WITHOUT, 0)


@pytest.mark.docker
def test_a_database_from_before_the_indexes_gets_them_after_the_start(engine):
    new = _indexes(engine)
    assert set(new) == set(TARGETS)
    with engine.begin() as c:
        for name in TARGETS:
            c.execute(text(f"DROP INDEX {name}"))
    # This is what they keep away.
    assert (_deleting_items(engine), _deleting_an_account(engine)) == (ITEMS_WITHOUT, ACCOUNT_WITHOUT)
    steps = [s for s in bm.STEPS if s.name in TARGETS]
    assert bm.run_steps(engine, steps) == dict.fromkeys(TARGETS, "built")
    assert _indexes(engine) == new
    assert not any([*_deleting_items(engine).values(), *_deleting_an_account(engine).values()])
    assert bm.run_steps(engine, steps) == dict.fromkeys(TARGETS, "present"), "the next start has nothing to do"


# ------------------------------------------------------------------- building them beside others, and other processes

def _drop_the_indexes(engine):
    with engine.begin() as c:
        for name in TARGETS:
            c.execute(text(f"DROP INDEX IF EXISTS {name}"))


def _leftovers(engine) -> list:
    """The indexes that no query reads and every write updates."""
    with engine.connect() as c:
        return [r[0] for r in c.execute(text("SELECT i.indexrelid::regclass::text FROM pg_index i "
                                             "WHERE NOT i.indisvalid"))]


class _Backup:
    """A transaction that reads the database as it is now, for long, as pg_dump does."""

    def __init__(self, engine):
        self.engine = create_engine(engine.url, isolation_level="REPEATABLE READ")

    def __enter__(self):
        self.reading = self.engine.connect()
        for table in set(TARGETS.values()):
            self.reading.execute(text(f"SELECT count(*) FROM {table}"))
        return self

    def __exit__(self, *_):
        self.reading.close()
        self.engine.dispose()


def _until(true, seconds=60):
    end = time.monotonic() + seconds
    while not true():
        assert time.monotonic() < end, "waited too long"
        time.sleep(0.1)


@pytest.mark.docker
def test_a_long_backup_leaves_no_index_behind_and_they_are_built_after_it(engine, monkeypatch, capsys):
    """Mutation: a build begun beside the backup: caught."""
    monkeypatch.setattr(bm, "LOCK_TIMEOUT_MS", 500)
    _drop_the_indexes(engine)
    steps = [s for s in bm.STEPS if s.name in TARGETS]
    with _Backup(engine):
        time.sleep(0.6)                 # open for longer than a build waits
        thread = bm.start_background(lambda: engine, steps, retry_seconds=0.5)
        _until(lambda: capsys.readouterr().out.count("waits for a transaction") >= 1)
        time.sleep(3)
        assert thread.is_alive() and _indexes(engine) == {} and _leftovers(engine) == []
    thread.join(60)
    assert not thread.is_alive() and set(_indexes(engine)) == set(TARGETS), "built without a restart"
    assert _leftovers(engine) == []


@pytest.mark.docker
def test_what_a_build_leaves_beside_a_backup_begun_after_it_is_dropped_before_the_next(engine, monkeypatch, capsys):
    """Mutations: tried only at the next start; the leftover kept: caught."""
    monkeypatch.setattr(bm, "LOCK_TIMEOUT_MS", 500)
    _drop_the_indexes(engine)
    steps = [s for s in bm.STEPS if s.name == "idx_file_uploaded_by"]
    asked = bm._OLD_READER_SQL
    with _Backup(engine):
        monkeypatch.setattr(bm, "_OLD_READER_SQL", text("SELECT :ms < 0"))      # it begins right after the look
        assert bm.run_steps(engine, steps) == {"idx_file_uploaded_by": "failed"}
        assert _leftovers(engine) == ["idx_file_uploaded_by"], "nothing can drop it while the backup reads the table"
        monkeypatch.setattr(bm, "_OLD_READER_SQL", asked)
        thread = bm.start_background(lambda: engine, steps, retry_seconds=0.5)
        time.sleep(1.5)
        assert thread.is_alive()
    thread.join(60)
    assert not thread.is_alive() and set(_indexes(engine)) == {"idx_file_uploaded_by"} and _leftovers(engine) == []
    assert "idx_file_uploaded_by rebuilt" in capsys.readouterr().out
    _drop_the_indexes(engine)


@pytest.mark.docker
def test_three_processes_that_start_at_once_build_each_index_once(engine, capsys):
    """Each step has a connection of its own, so three threads are to the database what three processes are. Mutation: a
    lock for each step, so that two builds wait for each other: caught."""
    for _ in range(3):
        _drop_the_indexes(engine)
        engines = [create_engine(engine.url) for _ in range(3)]
        threads = [bm.start_background(lambda own=own: own, [s for s in bm.STEPS if s.name in TARGETS],
                                       retry_seconds=0.2) for own in engines]
        for thread in threads:
            thread.join(120)
            assert not thread.is_alive()
        for own in engines:
            own.dispose()
        assert set(_indexes(engine)) == set(TARGETS) and _leftovers(engine) == []
        out = capsys.readouterr().out
        assert "did not complete" not in out, out
        assert [out.count(f"{name} built") for name in sorted(TARGETS)] == [1] * len(TARGETS), out


# ---------------------------------------------------------------------------------- the files of one folder of a vault

def _most_rows_at_once(conn, vault, folder) -> tuple:
    """How many files the folder's list has, and the most rows PostgreSQL took up in one step to find them."""
    asked = api._rows_in(Session(conn), vault, folder)[1].statement.compile(dialect=conn.engine.dialect)
    values = {k: str(v) if isinstance(v, uuid.UUID) else v for k, v in asked.params.items()}
    (plan,) = conn.exec_driver_sql("EXPLAIN (ANALYZE, FORMAT JSON) " + str(asked), values).scalar_one()
    plan = json.loads(plan) if isinstance(plan, str) else plan
    steps, seen = [plan["Plan"]], []
    while steps:
        step = steps.pop()
        steps.extend(step.get("Plans", ()))
        seen.append(step["Actual Rows"] + sum(n for name, n in step.items() if name.startswith("Rows Removed")))
    return plan["Plan"]["Actual Rows"], max(seen)


@pytest.mark.docker
def test_a_folders_list_reads_no_other_files(engine):
    """Ten files at the top of a vault with a folder of 3,000, beside the thousands at the top of the other vaults."""
    top, inside = 10, 3_000
    with engine.connect() as c:
        trans = c.begin()
        # Whatever the tests above left.
        c.execute(text("CREATE INDEX IF NOT EXISTS idx_file_vault_folder ON files (vault_id, folder_id)"))
        c.execute(text("INSERT INTO vaults (id, owner_id, name, type, size_limit, total_size_bytes, file_count, "
                       "team_key_version, dek_version, is_active) VALUES (md5('C')::uuid, md5('u')::uuid, 'C', "
                       "'standard', 1000000000, 0, 0, 1, 1, true)"))
        c.execute(text("INSERT INTO folders (id, vault_id, name) VALUES (md5('Cd')::uuid, md5('C')::uuid, 'd')"))
        c.execute(text("INSERT INTO files (id, vault_id, folder_id, name, original_name, size_bytes, storage_path) "
                       "SELECT md5('Cf' || n)::uuid, md5('C')::uuid, CASE WHEN n >= :top THEN md5('Cd')::uuid END, "
                       "'f' || n, 'f' || n, 10, 'C' || n FROM generate_series(0, :n - 1) AS n"),
                  {"n": top + inside, "top": top})
        c.execute(text("ANALYZE files"))
        vault, folder = c.execute(text("SELECT md5('C')::uuid, md5('Cd')::uuid")).one()
        assert _most_rows_at_once(c, vault, None) == (top, top)
        assert _most_rows_at_once(c, vault, folder) == (inside, inside)
        # This is what it keeps away.
        c.execute(text("DROP INDEX idx_file_vault_folder"))
        assert _most_rows_at_once(c, vault, None)[1] >= inside
        trans.rollback()
