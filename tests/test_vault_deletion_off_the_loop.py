"""Deleting a vault removes its directory off the event loop, and the reply still waits for it, offline.

POST /vaults/{id}/delete commits the vault's rows, then removes {storage}/<vault id>, which goes through every
file of the vault. That removal ran in the async handler itself, so a large vault's deletion held every other
request and live socket of the web process until it ended. Now the legal holds' gate asks its question on the
loop (VaultService.vault_dir_removal), the request's read transaction ends, and the removal runs in the lane of
app/core/off_loop.py for removals of whole directories (run_removal_to_end); the request waits for it there.

These drive the endpoint itself on a real event loop (tests/_async_run.py), against a real SQLite database with the
kept tables and a real storage directory, with a stand-in for the access checks (get_vault) and the audit logger.
The removal is held until another coroutine on the same loop has run: when it runs on the loop, nothing else can,
and the hold ends unreleased. tests/test_off_loop_callers.py reads the endpoint's source for the same hop.

The rows stay on the loop, and go in a few statements whatever the vault holds (VaultService.delete_vaults_rows_at_once,
the database's cascades); tests/test_vault_rows_deleted_alike.py holds them to the rows the ORM's cascades delete.
"""
import asyncio
import re
import shutil
import tempfile
import threading
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as S  # noqa: E402
from app.core import kept_tables  # noqa: E402
from app.core import models as m  # noqa: E402
from app.services import vault_service  # noqa: E402
from _async_run import run_coroutine  # noqa: E402

pytestmark = pytest.mark.unit

# How long the held removal waits for another coroutine of the loop to run before it gives up.
HOLD = 5.0


def _raw(endpoint):
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__
    return endpoint


class _World:
    def __init__(self, db, root, owner, vault):
        self.db, self.root, self.owner, self.vault = db, root, owner, vault
        self.vault_dir = root / str(vault.id)
        self.audited = []
        self.removals = []                      # (thread name, whether the request held a transaction)
        self.other_ran = threading.Event()
        self.removal_started = threading.Event()

    def delete(self):
        """The endpoint's coroutine, as FastAPI would call it."""
        return _raw(S.delete_vault)(self.vault.id, SimpleNamespace(headers={}), vault_password=None,
                                    x_vault_password=None, current_user=self.owner, db=self.db)

    async def other_request(self):
        """Another request on the same loop: runs once the removal has started."""
        while not self.removal_started.is_set():
            await asyncio.sleep(0.01)
        self.other_ran.set()


@pytest.fixture
def world(monkeypatch):
    from _kept_db import kept_database
    from app.core.config import settings
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, kept_database() as (make, _engine):
        root = Path(tmp) / "storage"
        root.mkdir()
        monkeypatch.setattr(settings, "file_storage_path", str(root))
        db = make()
        owner = m.User(id=uuid.uuid4(), username=f"o{uuid.uuid4().hex[:6]}", password_hash="x",
                       role=m.RoleEnum.USER, is_active=True)
        vault = m.Vault(id=uuid.uuid4(), name="Taxes", owner_id=owner.id)
        db.add_all([owner, vault])
        db.commit()
        w = _World(db, root, owner, vault)
        (w.vault_dir / "files").mkdir(parents=True)
        for n in range(3):
            (w.vault_dir / "files" / f"{n}.enc").write_bytes(b"x" * 64)

        class _Service(vault_service.VaultService):
            def get_vault(self, vault_id, user, *a, **k):
                # Access and password checks are another test's; the vault itself, as get_vault returns it.
                return self.db.query(m.Vault).filter(m.Vault.id == vault_id).first()

        monkeypatch.setattr(S, "VaultService", _Service)
        monkeypatch.setattr(S, "PermissionService", lambda db: object())
        monkeypatch.setattr(S, "get_client_ip", lambda request: "192.0.2.1")
        monkeypatch.setattr(S, "AuditLogger", lambda db: SimpleNamespace(
            log_vault_deleted=lambda vid, name, user, ip: w.audited.append((str(vid), w.vault_dir.exists()))))
        real_rmtree = shutil.rmtree

        def held_rmtree(path, *a, **k):
            w.removals.append((threading.current_thread().name, db.in_transaction()))
            w.removal_started.set()
            w.removals.append(w.other_ran.wait(HOLD))
            return real_rmtree(path, *a, **k)

        # The vault service's own name for the module, not the module: the fixture's clean-up uses shutil.rmtree too.
        monkeypatch.setattr(vault_service, "shutil", SimpleNamespace(rmtree=held_rmtree))
        try:
            yield w
        finally:
            db.close()


def test_another_request_runs_while_the_directory_is_removed_and_the_reply_waits_for_the_removal(world):
    async def scenario():
        other = asyncio.ensure_future(world.other_request())
        reply = await world.delete()
        gone_at_reply = not world.vault_dir.exists()
        await other
        return reply, gone_at_reply

    reply, gone_at_reply = run_coroutine(scenario(), timeout=30)
    (thread, in_transaction), other_ran = world.removals
    assert other_ran, "another request on the loop waited for the vault's directory to be removed"
    assert thread.startswith("removals"), f"the removal ran on {thread}, not in the lane for removals"
    assert in_transaction is False, "the request held its read transaction while it waited for the removal"
    assert gone_at_reply, "the reply came before the directory was removed"
    assert reply == {"message": "Vault Taxes deleted successfully"}
    assert world.db.query(m.Vault).filter(m.Vault.id == world.vault.id).first() is None
    assert world.audited == [(str(world.vault.id), True)], "the deletion is recorded once, before the removal"


def test_a_request_stopped_while_it_waits_for_the_removal_has_its_deletion_recorded_and_the_removal_ends(world):
    async def scenario():
        delete = asyncio.ensure_future(world.delete())
        while not world.removal_started.is_set():
            await asyncio.sleep(0.01)
        delete.cancel()
        world.other_ran.set()
        try:
            await delete
        except asyncio.CancelledError:
            return "cancelled"
        return "answered"

    assert run_coroutine(scenario(), timeout=30) == "cancelled"
    assert not world.vault_dir.exists(), "the removal was abandoned"
    assert world.audited == [(str(world.vault.id), True)]


@pytest.mark.parametrize("answer", ["kept", "not asked"])
def test_a_directory_the_holds_keep_stays_and_nothing_is_handed_to_the_lane(world, monkeypatch, answer):
    """The gate's question is asked on the loop once the rows are gone: when the holds keep the vault then, or cannot
    be asked, the directory stays, no removal runs, and the deletion of the rows is answered as before."""
    asked = []

    def vault_keeps(db, vault_id):
        asked.append(str(vault_id))
        if len(asked) == 1:
            return False                        # the route's own check before the deletion
        if answer == "kept":
            return True
        raise RuntimeError("the database went away")

    monkeypatch.setattr(kept_tables, "vault_keeps", vault_keeps)
    reply = run_coroutine(world.delete(), timeout=30)
    assert asked == [str(world.vault.id)] * 2
    assert reply == {"message": "Vault Taxes deleted successfully"}
    assert world.vault_dir.exists() and world.removals == []


def test_the_vaults_rows_go_in_a_few_statements_and_none_of_its_files_or_folders_is_read(world, monkeypatch):
    """However many files and folders the vault holds, the deletion of its rows reads none of them and deletes from
    each of its tables once: the files, the folders, the vault (the database's cascades do the rest). Through the
    ORM's cascades every file and folder was loaded and deleted a row at a time, on the loop: seconds for every few
    thousand files."""
    db = world.db
    folders = [uuid.uuid4() for _ in range(3)]
    for n, folder in enumerate(folders):
        db.execute(m.Folder.__table__.insert().values(id=folder, vault_id=world.vault.id, name=f"d{n}",
                                                       parent_folder_id=folders[0] if n else None))
    for n in range(12):
        db.execute(m.File.__table__.insert().values(id=uuid.uuid4(), vault_id=world.vault.id,
                                                     folder_id=folders[n % 3], name=f"f{n}", original_name=f"f{n}",
                                                     size_bytes=64, storage_path=f"{world.vault.id}/files/{n}.enc"))
    db.commit()
    seen, recording = [], []

    def note(_connection, _cursor, statement, _parameters, _context, _executemany):
        if recording:
            seen.append(" ".join(statement.split()))
    real = vault_service.VaultService.delete_vault_rows

    def delete_vault_rows(self, vault_id, user, **how):
        recording.append(True)
        try:
            return real(self, vault_id, user, **how)
        finally:
            recording.clear()
    monkeypatch.setattr(S.VaultService, "delete_vault_rows", delete_vault_rows)
    world.other_ran.set()                       # nothing else runs here: the removal is not held
    engine = db.get_bind()
    sa.event.listen(engine, "before_cursor_execute", note)
    try:
        reply = run_coroutine(world.delete(), timeout=30)
    finally:
        sa.event.remove(engine, "before_cursor_execute", note)
    assert reply == {"message": "Vault Taxes deleted successfully"}
    assert seen, "the deletion of the rows ran no statement"
    read = [s for s in seen if s.upper().startswith("SELECT") and re.search(r"\bFROM (files|folders)\b", s, re.I)]
    assert read == [], "the deletion of a vault's rows read its files or folders"
    deleted = [re.match(r"DELETE FROM (\w+)", s, re.I).group(1) for s in seen if s.upper().startswith("DELETE")]
    # Then, at the commit, the row that stops an earlier release while a vault keeps no version-2 wrap is brought
    # in line once: a vault deleted ends its hold (app/core/rollback_markers.py).
    assert deleted == ["files", "folders", "vaults", "data_requirements"]
    with world.db.get_bind().connect() as c:
        left = [c.execute(sa.select(sa.func.count()).select_from(t).where(t.c.vault_id == world.vault.id)).scalar()
                for t in (m.File.__table__, m.Folder.__table__)]
    assert left == [0, 0]
