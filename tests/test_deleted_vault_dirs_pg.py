"""The pruner's job over the directories deleted vaults left (app/core/deleted_vault_dirs.py) on a real PostgreSQL in a
throwaway container (docker), with the retired-id triggers (the start's own statements, sliced from
app/api/api_server.py) and the legal hold's kept tables and triggers installed as a deployment's start installs them.

A vault deleted through the real delete_vault, its directory left behind (the removal made to fail): the vaults
trigger records its id, and the job removes the directory once the deletion is an hour old, not before. The bulk
deletion of the server's operator the same. A hold on the deleted vault's id keeps the directory until it is
released. And while another runner holds the pruner's advisory lock, a pass removes nothing.
"""
import importlib.util
import secrets
import shutil
import socket
import subprocess
import tempfile
import textwrap
import time
import uuid
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import deleted_vault_dirs as dvd  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import retention  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-vaultdirs-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)


def _retire_trigger_statements() -> list:
    """The start's statements that make the retired-id triggers: the loop that builds them, sliced out of its source
    and loaded as a module of its own (a copy here would keep passing after the real one changed)."""
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    start = source.index("        for _tbl, _kind, _vault_expr in (")
    end = source.index("        from app.core.webauthn_settings import", start)
    body = textwrap.indent(textwrap.dedent(source[start:end]), "    ")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "_retire_ddl_extract.py"
        path.write_text("def statements():\n    _retire_ddl = []\n" + body + "    return _retire_ddl\n",
                        encoding="utf-8")
        spec = importlib.util.spec_from_file_location(path.stem, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    found = module.statements()
    assert len(found) == 12 and any("trg_vaults_retire" in s for s in found)
    return found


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
                         "-e", "POSTGRES_DB=vaultdirsdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/vaultdirsdb"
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
        from app.core import kept_chats, kept_tables
        with sessionmaker(bind=made)() as db:
            for statement in _retire_trigger_statements():
                db.execute(text(statement))
            kept_tables.install(db)
            kept_chats.install(db)          # the files' trigger reads the chats' kept table, as the start installs both
            db.commit()
        yield made
    finally:
        if made is not None:
            made.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.fixture
def world(engine, tmp_path, monkeypatch):
    from app.core.config import settings
    root = tmp_path / "storage"
    root.mkdir()
    monkeypatch.setattr(settings, "file_storage_path", str(root))
    monkeypatch.setattr(dvd, "_said_unexplained", None)
    make = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    return SimpleNamespace(engine=engine, make=make, root=root, monkeypatch=monkeypatch)


def _vault(world):
    """An owner and a vault with a file's blob in its directory."""
    db = world.make()
    owner = m.User(id=uuid.uuid4(), username=f"o{uuid.uuid4().hex[:8]}", password_hash="x", role=m.RoleEnum.USER,
                   is_active=True)
    vault = m.Vault(id=uuid.uuid4(), name="v", owner_id=owner.id)
    db.add(owner)
    db.flush()
    db.add(vault)
    db.commit()
    ids = (owner.id, vault.id)
    db.close()
    (world.root / str(ids[1]) / "files").mkdir(parents=True)
    (world.root / str(ids[1]) / "files" / str(uuid.uuid4())).write_bytes(b"x" * 10)
    return ids


def _service(db):
    from app.core.authorization import PermissionService
    from app.services.vault_service import VaultService
    return VaultService(db, PermissionService(db))


def _spent(world, vid):
    with world.engine.begin() as c:
        row = c.execute(text("SELECT kind, spent_at FROM retired_object_ids WHERE id = :id"), {"id": vid}).one()
    assert row[0] == m.RetiredObjectId.KIND_VAULT
    return row[1]


def _sweep(world, now):
    return dvd.sweep(retention.Pass(world.make, now=now, batch_rows=100, budget_seconds=60))


def _delete_leaving_the_directory(world):
    """A vault deleted through delete_vault, its directory's removal made to fail: what a failed rmtree leaves (and
    a process stopped between the commit and the removal)."""
    from app.services import vault_service

    def refuses(path, *a, **k):
        raise PermissionError("in use")

    owner_id, vid = _vault(world)
    db = world.make()
    try:
        with world.monkeypatch.context() as patch:
            patch.setattr(vault_service, "shutil", SimpleNamespace(rmtree=refuses))
            _service(db).delete_vault(vid, db.get(m.User, owner_id))
    finally:
        db.close()
    assert (world.root / str(vid)).exists()
    return vid


def test_a_vault_deleted_through_the_trigger_leaves_its_directory_and_the_job_removes_it_after_the_hour(world):
    vid = _delete_leaving_the_directory(world)
    spent = _spent(world, vid)
    early = _sweep(world, spent + timedelta(minutes=30))
    assert (world.root / str(vid)).exists() and early.dirs_removed == 0 and early.dirs_unexplained == 0
    done = _sweep(world, spent + timedelta(minutes=61))
    assert not (world.root / str(vid)).exists()
    assert (done.dirs_removed, done.bytes_reclaimed) == (1, 10)
    with world.engine.begin() as c:
        rows = c.execute(text("SELECT details FROM audit_logs WHERE action = 'retention_pruned' "
                              "AND resource_id = :job"), {"job": dvd.JOB}).all()
    assert [r[0]["dirs_removed"] for r in rows] == [1]


def test_the_operators_bulk_deletion_is_swept_the_same(world):
    _owner, vid = _vault(world)
    db = world.make()
    try:
        _service(db).delete_vaults_rows_at_once([vid], "operator@host")
        db.commit()
    finally:
        db.close()
    spent = _spent(world, vid)
    assert _sweep(world, spent + timedelta(minutes=61)).dirs_removed == 1
    assert not (world.root / str(vid)).exists()


def test_a_hold_on_the_deleted_vaults_id_keeps_its_directory_until_it_is_released(world):
    vid = _delete_leaving_the_directory(world)
    spent = _spent(world, vid)
    case_id = uuid.uuid4()
    with world.engine.begin() as c:
        auditor = c.execute(text("SELECT id FROM users LIMIT 1")).scalar()
        c.execute(text("INSERT INTO compliance_cases (id, status, purpose, legal_basis, lia_reference, auditor_id, "
                       "auditor_username, justification_enc, owner_note_enc, hold_requested, access_days, "
                       "requested_at, created_at, updated_at) VALUES (:id, 'hold_only', 'litigation_hold', "
                       "'legal_obligation', 'LIA-1', :auditor, 'uma', 'sealed', 'sealed', true, 0, now(), now(), "
                       "now())"), {"id": case_id, "auditor": auditor})
        # The hold row has no foreign key to the vault (it outlives it): one whose vault row is gone.
        c.execute(text("INSERT INTO legal_hold_vaults (case_id, vault_id, placed_by_username, placed_at) "
                       "VALUES (:c, :v, 'a', now())"), {"c": case_id, "v": vid})
    held = _sweep(world, spent + timedelta(hours=2))
    assert (world.root / str(vid)).exists() and (held.dirs_removed, held.dirs_left) == (0, 1)
    with world.engine.begin() as c:
        c.execute(text("UPDATE legal_hold_vaults SET released_at = now() WHERE vault_id = :v"), {"v": vid})
    assert _sweep(world, spent + timedelta(hours=2)).dirs_removed == 1
    assert not (world.root / str(vid)).exists()


def test_while_another_runner_holds_the_lock_a_pass_removes_nothing(world, monkeypatch):
    vid = _delete_leaving_the_directory(world)
    spent = _spent(world, vid)
    monkeypatch.setattr(retention, "JOBS", [j for j in retention.JOBS if j.name == dvd.JOB])
    lock = {"c": retention.RUNNER_LOCK[0], "k": retention.RUNNER_LOCK[1]}
    other = world.engine.connect().execution_options(isolation_level="AUTOCOMMIT")
    try:
        other.execute(text("SELECT pg_advisory_lock(:c, :k)"), lock)
        assert retention.run_pass(world.make, engine=world.engine, now=spent + timedelta(hours=2)) is None
        assert (world.root / str(vid)).exists()
        other.execute(text("SELECT pg_advisory_unlock(:c, :k)"), lock)
    finally:
        other.close()
    done = retention.run_pass(world.make, engine=world.engine, now=spent + timedelta(hours=2))
    assert done is not None and dict(done)[dvd.JOB].deleted == 1
    assert not (world.root / str(vid)).exists()
