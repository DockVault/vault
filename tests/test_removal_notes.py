"""What a stop of the server leaves of a deleted file on the disk is found and removed (app/core/removal_notes.py).

A deletion commits its row, then overwrites and removes the bytes. Each way of deleting a file is stopped here between
the two, against a real (SQLite) database and real files, and the pruner's job then removes what is left: and only
that. A file whose row stands, that a hold keeps, or that no deletion noted stays.
"""
import gc
import json
import os
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import kept_tables, removal_notes, retention  # noqa: E402
from app.core import models as m  # noqa: E402
from app.services.vault_service import VaultService  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent


class _Stopped(BaseException):
    """The process ends here."""


class _Allow:
    def require_vault_permission(self, *_a, **_k):
        return None


class _World:
    def __init__(self, make, root):
        self.make, self.root, self.db = make, root, make()
        self.owner = m.User(id=uuid.uuid4(), username=f"o{uuid.uuid4().hex[:6]}", password_hash="x",
                            role=m.RoleEnum.USER, is_active=True)
        self.vault = m.Vault(id=uuid.uuid4(), name="v", owner_id=self.owner.id, expire_files_after_days=1,
                             expire_files_unit="days")
        self.db.add_all([self.owner, self.vault])
        self.db.commit()

    def service(self):
        service = VaultService(self.db, _Allow())
        service.storage_path = self.root
        return service

    def blob(self, content=b"secret"):
        rel = f"{self.vault.id}/files/{uuid.uuid4()}"
        (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
        (self.root / rel).write_bytes(content)
        return rel

    def file(self, **kw):
        row = m.File(id=uuid.uuid4(), vault_id=self.vault.id, size_bytes=6, storage_path=self.blob(), **kw)
        self.db.add(row)
        self.db.commit()
        return row

    def notes(self):
        where = self.root / removal_notes.DIRECTORY
        return sorted(os.listdir(where)) if where.is_dir() else []

    def note(self, *rel_paths):
        """As a deletion that is over left it."""
        note = removal_notes.write(self.root, rel_paths)
        note._handle.close()

    def sweep(self, budget=60.0):
        return removal_notes.sweep(retention.Pass(self.make, batch_rows=100, budget_seconds=budget))


@pytest.fixture
def world(monkeypatch):
    from _kept_db import kept_database
    from app.core.config import settings
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, kept_database() as (make, _engine):
        root = Path(tmp) / "storage"
        root.mkdir()
        monkeypatch.setattr(settings, "file_storage_path", str(root))
        if removal_notes.fcntl is None:
            monkeypatch.setattr(removal_notes, "GRACE", timedelta(0))
        w = _World(make, root)
        yield w
        w.db.close()


def _stopped_before_the_bytes_go(monkeypatch, delete):
    with monkeypatch.context() as patched:
        def stop(*_a, **_k):
            raise _Stopped()
        patched.setattr(VaultService, "_destroy", stop)
        with pytest.raises(_Stopped):
            delete()
    gc.collect()                # the process is gone, and with it its hold on the note


def _delete(world):
    file = world.file()
    return [file.storage_path], lambda: world.service().delete_file(file.id, world.owner)


def _expire(world):
    files = [world.file(expires_at=datetime.utcnow() - timedelta(hours=1)) for _ in range(3)]
    return [f.storage_path for f in files], lambda: world.service().cleanup_expired_files()


def _replace(world):
    file = world.file(name="a.txt", original_name="a.txt")

    def replace():
        service = world.service()
        stale = service._stage_same_name_replacement(world.vault, world.vault.id, None, filename="a.txt")
        world.db.commit()
        service._remove_blobs(stale)
    return [file.storage_path], replace


def _purge(world):
    from app.core import legal_holds
    rel = world.blob()
    past = datetime.utcnow() - timedelta(days=400)
    world.db.add(m.HeldFile(id=uuid.uuid4(), vault_id=world.vault.id, storage_path=rel, size_bytes=6,
                            kept_reason="deleted", kept_at=past, purge_after=past))
    world.db.commit()

    def destroy(paths):
        world.service()._destroy_blobs(paths)
    return [rel], lambda: legal_holds.purge(world.make, destroy=destroy)


@pytest.mark.parametrize("way", [_delete, _expire, _replace, _purge])
def test_what_a_stop_leaves_is_removed_by_the_job_and_nothing_else_is(world, monkeypatch, way):
    other, never_noted = world.file(), world.blob()
    paths, delete = way(world)
    _stopped_before_the_bytes_go(monkeypatch, delete)
    assert all((world.root / rel).read_bytes() == b"secret" for rel in paths) and len(world.notes()) == 1
    assert world.db.query(m.File).filter(m.File.storage_path.in_(paths)).count() == 0
    assert world.sweep() == len(paths)
    assert not any((world.root / rel).exists() for rel in paths) and not world.notes()
    assert (world.root / other.storage_path).exists() and (world.root / never_noted).exists()


@pytest.mark.parametrize("way", [_delete, _expire, _replace, _purge])
def test_a_deletion_that_ends_leaves_no_note(world, way):
    paths, delete = way(world)
    delete()
    assert not any((world.root / rel).exists() for rel in paths) and not world.notes()


def test_the_bytes_are_overwritten_before_they_go(world, monkeypatch):
    from app.services import encrypted_file_storage
    (rel,), delete = _delete(world)
    _stopped_before_the_bytes_go(monkeypatch, delete)
    overwritten, real = [], encrypted_file_storage.overwrite
    monkeypatch.setattr(encrypted_file_storage, "overwrite", lambda path: (overwritten.append(path), real(path)))
    world.sweep()
    assert overwritten == [world.root / rel]


def test_a_deletion_that_does_not_commit_keeps_its_file(world, monkeypatch):
    file = world.file()
    rel, fid = file.storage_path, file.id
    monkeypatch.setattr(world.db, "commit", lambda: (_ for _ in ()).throw(_Stopped()))
    with pytest.raises(_Stopped):
        world.service().delete_file(fid, world.owner)
    monkeypatch.undo()
    monkeypatch.setattr(removal_notes, "GRACE", timedelta(0))
    world.db.rollback()
    gc.collect()
    assert len(world.notes()) == 1
    assert removal_notes.sweep(retention.Pass(world.make, batch_rows=100, budget_seconds=60), root=world.root) == 0
    assert (world.root / rel).read_bytes() == b"secret" and not world.notes()


def test_a_folder_stopped_part_way_keeps_the_files_it_did_not_reach(world):
    folder = m.Folder(id=uuid.uuid4(), vault_id=world.vault.id, name="f")
    world.db.add(folder)
    world.db.commit()
    files = {f.id: f.storage_path for f in (world.file(folder_id=folder.id) for _ in range(4))}
    deletion = world.service().deletion_of_folder_tree(world.vault.id, folder.id, world.owner)
    next(deletion)()            # one removed
    next(deletion)              # the second one's row is gone, its bytes are not
    assert world.sweep() == 0, "the deletion goes on: its note is its own"
    deletion.close()
    del deletion
    gc.collect()
    left = {rel for rel in files.values() if (world.root / rel).exists()}
    stand = {files[fid] for (fid,) in world.db.query(m.File.id).all()}
    assert len(left) == 3 and len(stand) == 2 and len(world.notes()) == 1
    assert world.sweep() == 1 and not world.notes()
    assert {rel for rel in files.values() if (world.root / rel).exists()} == stand


def test_a_folder_deleted_whole_writes_one_note_and_leaves_none(world, monkeypatch):
    folder = m.Folder(id=uuid.uuid4(), vault_id=world.vault.id, name="f")
    world.db.add(folder)
    world.db.commit()
    for _ in range(5):
        world.file(folder_id=folder.id)
    written, real = [], removal_notes.write
    monkeypatch.setattr(removal_notes, "write", lambda root, paths: (written.append(len(paths)), real(root, paths))[1])
    assert world.service().delete_folder_tree(world.vault.id, folder.id, world.owner).deleted == 5
    assert written == [5] and not world.notes()


@pytest.mark.skipif(removal_notes.fcntl is None, reason="no file locks between processes here")
def test_the_note_of_a_deletion_under_way_in_another_process_waits_until_that_process_ends(world):
    rel = world.blob()
    other = subprocess.Popen([sys.executable, "-c", (
        "import sys; from app.core import removal_notes; note = removal_notes.write(sys.argv[1], [sys.argv[2]]);"
        "print('noted', flush=True); sys.stdin.read()"), str(world.root), rel],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=ROOT)
    try:
        assert other.stdout.readline().strip() == b"noted"
        assert world.sweep() == 0 and (world.root / rel).exists() and len(world.notes()) == 1
    finally:
        other.kill()            # as the system ends it, with no word to anybody
        other.communicate(timeout=20)
    assert world.sweep() == 1 and not (world.root / rel).exists() and not world.notes()


def _hold(world):
    world.db.add(m.HeldFile(id=uuid.uuid4(), vault_id=world.vault.id, storage_path="elsewhere", size_bytes=1,
                            kept_reason="deleted", kept_at=datetime.utcnow()))
    world.db.commit()


def test_while_a_hold_keeps_anything_of_the_vault_the_note_waits(world, monkeypatch):
    """Whenever it was placed: also after the file was deleted."""
    (rel,), delete = _delete(world)
    _stopped_before_the_bytes_go(monkeypatch, delete)
    _hold(world)
    assert world.sweep() == 0 and (world.root / rel).read_bytes() == b"secret" and len(world.notes()) == 1
    world.db.query(m.HeldFile).delete()
    world.db.commit()
    assert world.sweep() == 1 and not (world.root / rel).exists()


def test_when_the_holds_cannot_be_asked_nothing_goes(world, monkeypatch):
    rel = world.blob()
    world.note(rel)
    with monkeypatch.context() as patched:
        def broken(*_a):
            raise RuntimeError("the database went away")
        patched.setattr(kept_tables, "kept_rows", broken)
        assert world.sweep() == 0
        patched.setattr(kept_tables, "vault_keeps", broken)
        with pytest.raises(RuntimeError):
            world.sweep()
    assert (world.root / rel).exists() and len(world.notes()) == 1
    assert world.sweep() == 1


def test_a_note_reaches_nothing_but_a_plain_file_of_a_vault(world, tmp_path):
    outside = tmp_path / "keep"
    outside.write_bytes(b"not the vault's")
    (world.root / "_uploads").mkdir()
    (world.root / "_uploads" / "part").write_bytes(b"x")
    directory = str(world.vault.id)
    (world.root / directory / "files").mkdir(parents=True)
    named = [str(outside), "_uploads/part", f"{directory}/files", f"{directory}/../_uploads/part", directory, "", "/"]
    try:
        os.symlink(outside, world.root / directory / "files" / "link")
        os.symlink(tmp_path, world.root / directory / "way", target_is_directory=True)
        named += [f"{directory}/files/link", f"{directory}/way/keep"]
    except (OSError, NotImplementedError):
        pass
    world.note(*named)
    assert world.sweep() == 0 and not world.notes()
    assert outside.read_bytes() == b"not the vault's" and (world.root / "_uploads" / "part").exists()


def test_a_note_never_finished_or_damaged_removes_nothing(world):
    rel = world.blob()
    where = world.root / removal_notes.DIRECTORY
    where.mkdir()
    (where / "a.new").write_text(json.dumps([rel]))
    (where / "b").write_text('["')
    (where / "c").write_text("5")
    assert world.sweep() == 0 and not world.notes() and (world.root / rel).exists()


def test_a_deletion_goes_on_when_no_note_can_be_written(world, monkeypatch):
    """A full disk is where people delete."""
    def full(*_a, **_k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(removal_notes.durable_write, "sync_file", full)
    monkeypatch.setattr("app.services.encrypted_file_storage.durable_write.sync_file", full)
    (rel,), delete = _delete(world)
    delete()
    assert not (world.root / rel).exists() and not world.notes()


def test_a_pass_whose_time_is_up_leaves_the_rest_for_the_next(world):
    rel = world.blob()
    world.note(rel)
    assert world.sweep(budget=-1) == 0 and (world.root / rel).exists() and len(world.notes()) == 1
    assert world.sweep() == 1


def test_it_is_a_job_of_the_pruner(world):
    rel = world.blob()
    world.note(rel)
    job = next(j for j in retention.JOBS if j.name == "deleted_files")
    assert job.held is False
    assert job.run(retention.Pass(world.make, batch_rows=100, budget_seconds=60)).deleted == 1
