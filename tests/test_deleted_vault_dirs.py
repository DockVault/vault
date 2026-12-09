"""The pruner's job over the directories deleted vaults left on the disk (app/core/deleted_vault_dirs.py), offline.

A directory goes only when its name is a vault id in its canonical form, it is a directory itself and directly in
the storage root (no link, no junction), the id is a deleted vault's in the retired-id ledger (kind 3), no vaults
row has it, the deletion is more than an hour old, and the gate (VaultService._destroy_vault_dir: the legal holds
first, kept when they cannot be asked) agrees. A UUID directory nothing explains is counted and said, never removed.
A pass removes at most MAX_PER_PASS directories (those the gate keeps do not count), and hands none to the gate once
its time is up. On SQLite no trigger fills the ledger or the kept tables, so each test writes the rows the triggers
would write; the trigger-fed ledger and a hold on PostgreSQL are in test_deleted_vault_dirs_pg.py.
"""
import os
import shutil
import sys
import tempfile
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import deleted_vault_dirs as dvd  # noqa: E402
from app.core import kept_tables  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import retention  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 10, 20, 12, 0, 0)
LONG_AGO = NOW - timedelta(hours=2)


class _World:
    def __init__(self, make, root, outside):
        self.make, self.root, self.outside = make, root, outside
        self.asked = []
        self.said = []

    def db(self):
        return self.make()

    def owner(self):
        db = self.make()
        user = m.User(id=uuid.uuid4(), username=f"o{uuid.uuid4().hex[:8]}", password_hash="x", role=m.RoleEnum.USER,
                      is_active=True)
        db.add(user)
        db.commit()
        uid = user.id
        db.close()
        return uid

    def vault_row(self, vid):
        owner = self.owner()
        db = self.make()
        db.add(m.Vault(id=vid, name="v", owner_id=owner))
        db.commit()
        db.close()

    def retire(self, vid, spent=LONG_AGO, kind=m.RetiredObjectId.KIND_VAULT):
        """The row the vaults table's trigger writes in the deleting transaction."""
        db = self.make()
        db.add(m.RetiredObjectId(id=vid, kind=kind, vault_id=None, spent_at=spent))
        db.commit()
        db.close()

    def directory(self, name, sizes=(5, 7)):
        """A vault's directory as the vault lays it out: files/<blob> and folders/<id>/<blob>."""
        path = self.root / name
        (path / "files").mkdir(parents=True)
        (path / "folders" / str(uuid.uuid4())).mkdir(parents=True)
        for n, size in enumerate(sizes):
            where = path / "files" if n % 2 == 0 else next((path / "folders").iterdir())
            (where / str(uuid.uuid4())).write_bytes(b"x" * size)
        return path

    def deleted(self, vid=None, spent=LONG_AGO, sizes=(5, 7)):
        vid = vid or uuid.uuid4()
        self.retire(vid, spent)
        return vid, self.directory(str(vid), sizes)

    def sweep(self, now=NOW, budget=60.0):
        return dvd.sweep(retention.Pass(self.make, now=now, batch_rows=100, budget_seconds=budget))

    def rows(self):
        db = self.make()
        try:
            return [r.details for r in db.query(m.AuditLog).filter(m.AuditLog.action == "retention_pruned",
                                                                   m.AuditLog.resource_id == dvd.JOB).all()]
        finally:
            db.close()


@pytest.fixture
def world(monkeypatch):
    from _kept_db import kept_database
    from app.core.config import settings
    from app.services.vault_service import VaultService
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, kept_database() as (make, _engine):
        root = Path(tmp) / "storage"
        root.mkdir()
        outside = Path(tmp) / "outside"
        outside.mkdir()
        (outside / "keep.txt").write_bytes(b"not the vault's")
        monkeypatch.setattr(settings, "file_storage_path", str(root))
        monkeypatch.setattr(dvd, "_said_unexplained", None)
        w = _World(make, root, outside)
        real = VaultService._destroy_vault_dir

        def spy(self, vault_id):
            w.asked.append(str(vault_id))
            return real(self, vault_id)

        monkeypatch.setattr(VaultService, "_destroy_vault_dir", spy)
        monkeypatch.setattr(retention, "_say", w.said.append)
        yield w


def _link(target: Path, link: Path):
    """A directory symlink, or a skip where this host may not make one."""
    try:
        os.symlink(target, link, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"no directory symlinks here ({type(exc).__name__})")


# --------------------------------------------------------------------------- what goes, and what is recorded

def test_a_deleted_vaults_directory_goes_after_the_grace_and_the_pass_is_recorded(world):
    vid, path = world.deleted(sizes=(5, 7))
    done = world.sweep()
    assert not path.exists()
    assert world.asked == [str(vid)]
    assert (done.scanned_dirs, done.dirs_removed, done.bytes_reclaimed, done.dirs_left, done.dirs_unexplained,
            done.dirs_waiting) == (1, 1, 12, 0, 0, 0)
    assert world.rows() == [{"job": "deleted_vault_dirs", "scanned_dirs": 1, "dirs_removed": 1,
                             "bytes_reclaimed": 12, "dirs_left": 0, "dirs_unexplained": 0}]


def test_the_pruners_job_reports_what_it_removed(world):
    world.deleted()
    world.deleted()
    p = retention.Pass(world.make, now=NOW, batch_rows=100, budget_seconds=60)
    assert retention.sweep_deleted_vault_dirs(p).deleted == 2
    assert list(world.root.iterdir()) == []


def test_a_pass_with_nothing_to_remove_writes_no_row(world):
    world.deleted(spent=NOW - timedelta(minutes=5))
    (world.root / "_uploads").mkdir()
    done = world.sweep()
    assert done.dirs_removed == 0 and world.rows() == []


def test_a_missing_storage_root_is_nothing_to_do(world):
    shutil.rmtree(world.root)
    done = world.sweep()
    assert (done.scanned_dirs, done.dirs_removed) == (0, 0)


def test_inside_the_grace_a_deleted_vaults_directory_stays_and_goes_once_it_has_run(world):
    vid, path = world.deleted(spent=NOW - timedelta(minutes=59))
    world.sweep()
    assert path.exists() and world.asked == []
    world.sweep(now=NOW + timedelta(minutes=2))
    assert not path.exists() and world.asked == [str(vid)]


def test_a_vaults_directory_stays_while_a_vaults_row_has_its_id(world):
    """A live vault's id is never in the ledger (an id there is never issued again); were it there, its row still
    keeps its directory."""
    vid = uuid.uuid4()
    world.vault_row(vid)
    world.retire(vid)
    path = world.directory(str(vid))
    done = world.sweep()
    assert path.exists() and world.asked == []
    assert done.dirs_unexplained == 0


def test_a_live_vaults_directory_with_no_ledger_row_is_not_unexplained(world):
    vid = uuid.uuid4()
    world.vault_row(vid)
    path = world.directory(str(vid))
    done = world.sweep()
    assert path.exists() and (done.scanned_dirs, done.dirs_unexplained) == (1, 0)


def test_only_a_retired_vault_id_counts_not_a_files_or_a_folders(world):
    paths = []
    for kind in (m.RetiredObjectId.KIND_FILE, m.RetiredObjectId.KIND_FOLDER):
        oid = uuid.uuid4()
        world.retire(oid, kind=kind)
        paths.append(world.directory(str(oid)))
    done = world.sweep()
    assert all(p.exists() for p in paths) and world.asked == []
    assert done.dirs_unexplained == 2


# --------------------------------------------------------------------------- what nothing explains

def test_a_uuid_directory_nothing_explains_is_counted_said_and_never_removed(world):
    stray = world.directory(str(uuid.uuid4()))
    _vid, gone = world.deleted()
    done = world.sweep()
    assert stray.exists() and not gone.exists()
    assert (done.dirs_removed, done.dirs_unexplained) == (1, 1)
    assert world.rows()[0]["dirs_unexplained"] == 1
    assert len(world.said) == 1 and "1 directories named as vaults" in world.said[0]
    # Said again only when the count changes, not every pass.
    world.sweep()
    assert len(world.said) == 1
    world.directory(str(uuid.uuid4()))
    assert world.sweep().dirs_unexplained == 2
    assert len(world.said) == 2 and "2 directories" in world.said[1]
    assert stray.exists()


def test_the_new_detail_key_is_classified():
    from app.core import audit_privacy
    assert audit_privacy.DETAIL_KEYS["dirs_unexplained"] == audit_privacy.DETAIL_KEYS["dirs_left"]


# --------------------------------------------------------------------------- the path checks

@pytest.mark.parametrize("spelling", [str.upper, lambda s: "{" + s + "}", lambda s: s.replace("-", ""),
                                      lambda s: "urn:uuid:" + s], ids=["upper", "braced", "bare-hex", "urn"])
def test_a_name_that_is_not_the_canonical_spelling_of_a_deleted_vaults_id_is_never_touched(world, spelling):
    vid = uuid.uuid4()
    world.retire(vid)
    name = spelling(str(vid))
    if sys.platform == "win32" and ":" in name:
        pytest.skip("a name with a colon is not a directory name on Windows")
    path = world.directory(name)
    done = world.sweep()
    assert path.exists() and world.asked == []
    assert (done.scanned_dirs, done.dirs_unexplained) == (1, 0)


@pytest.mark.parametrize("name", ["_uploads", ".sftp_tmp", "x", "not-a-uuid-at-all"])
def test_what_is_not_named_as_a_vault_is_never_touched(world, name):
    path = world.directory(name)
    done = world.sweep()
    assert path.exists() and world.asked == [] and done.dirs_unexplained == 0


def test_a_file_named_as_a_deleted_vault_is_never_touched(world):
    vid = uuid.uuid4()
    world.retire(vid)
    (world.root / str(vid)).write_bytes(b"a file")
    world.sweep()
    assert (world.root / str(vid)).read_bytes() == b"a file" and world.asked == []


def test_a_link_named_as_a_deleted_vault_to_a_directory_inside_the_root_is_never_handed_to_the_gate(world):
    """Its resolved parent is the root, so only os.lstat tells it is a link."""
    inner = world.root / "_uploads"
    inner.mkdir()
    (inner / "chunk").write_bytes(b"an upload")
    vid = uuid.uuid4()
    world.retire(vid)
    _link(inner, world.root / str(vid))
    world.sweep()
    assert world.asked == []
    assert os.path.islink(world.root / str(vid)) and (inner / "chunk").read_bytes() == b"an upload"


def test_a_link_named_as_a_deleted_vault_to_a_directory_outside_the_root_survives_and_so_does_its_target(world):
    vid = uuid.uuid4()
    world.retire(vid)
    _link(world.outside, world.root / str(vid))
    done = world.sweep()
    assert world.asked == [] and done.dirs_removed == 0
    assert os.path.islink(world.root / str(vid))
    assert (world.outside / "keep.txt").read_bytes() == b"not the vault's"


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are Windows'; a link elsewhere is a symlink")
def test_a_junction_named_as_a_deleted_vault_survives_and_so_does_its_target(world):
    """A junction lstat reads as a directory, not a link: only its resolved parent tells it is not in the root."""
    import _winapi
    vid = uuid.uuid4()
    world.retire(vid)
    _winapi.CreateJunction(str(world.outside), str(world.root / str(vid)))
    world.sweep()
    assert world.asked == []
    assert (world.root / str(vid)).exists() and (world.outside / "keep.txt").read_bytes() == b"not the vault's"


def test_a_link_inside_a_deleted_vaults_directory_is_removed_without_following_it(world):
    vid, path = world.deleted()
    inner = path / "files" / "elsewhere"
    try:
        os.symlink(world.outside, inner, target_is_directory=True)
    except (OSError, NotImplementedError):
        if sys.platform != "win32":
            pytest.skip("no directory symlinks here")
        import _winapi
        _winapi.CreateJunction(str(world.outside), str(inner))
    done = world.sweep()
    assert not path.exists() and done.dirs_removed == 1
    assert (world.outside / "keep.txt").read_bytes() == b"not the vault's"


def test_the_remover_refuses_a_link_handed_to_it_on_every_platform(world, monkeypatch):
    """Behind the checks: were a link handed to the gate (swapped in after the last check), shutil.rmtree refuses a
    link given to it, on Linux through file descriptors and on Windows by its own check."""
    from app.services.vault_service import VaultService
    vid = uuid.uuid4()
    _link(world.outside, world.root / str(vid))
    db = world.make()
    try:
        svc = VaultService.__new__(VaultService)
        svc.db, svc.storage_path = db, world.root
        assert svc._destroy_vault_dir(vid) is False
    finally:
        db.close()
    assert (world.outside / "keep.txt").read_bytes() == b"not the vault's"


def _swap_for_a_file(world, path):
    shutil.rmtree(path)
    path.write_bytes(b"a file")


def _swap_for_a_link(world, path):
    shutil.rmtree(path)
    try:
        os.symlink(world.outside, path, target_is_directory=True)
    except (OSError, NotImplementedError):
        if sys.platform != "win32":
            pytest.skip("no directory symlinks here")
        import _winapi
        _winapi.CreateJunction(str(world.outside), str(path))


@pytest.mark.parametrize("swap", [_swap_for_a_file, _swap_for_a_link], ids=["a file", "a link"])
def test_an_entry_swapped_after_the_scan_is_never_handed_to_the_gate(world, monkeypatch, swap):
    """The scan found a deleted vault's directory; while the pass read the ledger it became something else. The entry
    is looked at again just before the gate is asked, so the gate is never asked and nothing counts as left.
    Mutation: that second look left out: the gate asked about the swapped entry; caught."""
    vid, path = world.deleted()
    real = dvd._ledger

    def ledger_then_swap(db, ids):
        found = real(db, ids)
        swap(world, path)
        return found

    monkeypatch.setattr(dvd, "_ledger", ledger_then_swap)
    done = world.sweep()
    assert world.asked == []
    assert (done.dirs_removed, done.dirs_left, done.dirs_waiting) == (0, 0, 0)
    assert os.path.lexists(path) and world.rows() == []
    if path.is_file():
        assert path.read_bytes() == b"a file"
    assert (world.outside / "keep.txt").read_bytes() == b"not the vault's"


# --------------------------------------------------------------------------- the gate

def test_a_held_vaults_directory_stays_and_goes_once_the_hold_is_released(world):
    vid, path = world.deleted()
    db = world.make()
    db.add(m.LegalHoldVault(case_id=uuid.uuid4(), vault_id=vid, placed_by_username="a"))
    db.commit()
    done = world.sweep()
    assert path.exists() and world.asked == [str(vid)]
    assert (done.dirs_removed, done.dirs_left) == (0, 1) and world.rows() == []
    db.query(m.LegalHoldVault).update({m.LegalHoldVault.released_at: NOW})
    db.commit()
    db.close()
    world.sweep()
    assert not path.exists()


def test_a_directory_whose_kept_rows_wait_for_their_purge_stays(world):
    vid, path = world.deleted()
    db = world.make()
    db.add(m.HeldFile(id=uuid.uuid4(), vault_id=vid, storage_path=f"{vid}/files/b", size_bytes=8,
                      kept_reason="deleted", kept_at=NOW))
    db.commit()
    db.close()
    assert world.sweep().dirs_left == 1
    assert path.exists()


def test_when_the_holds_cannot_be_asked_the_directory_stays(world, monkeypatch):
    vid, path = world.deleted()

    def broken(db, vault_id):
        raise RuntimeError("the database went away")

    monkeypatch.setattr(kept_tables, "vault_keeps", broken)
    done = world.sweep()
    assert path.exists() and world.asked == [str(vid)] and done.dirs_left == 1


def test_a_removal_that_fails_is_counted_as_left(world, monkeypatch):
    from app.services import vault_service

    def refuses(path, *a, **k):
        raise PermissionError("in use")

    _vid, path = world.deleted()
    # The vault service's own name for the module, not the module: the fixture's clean-up uses shutil.rmtree too.
    monkeypatch.setattr(vault_service, "shutil", SimpleNamespace(rmtree=refuses))
    done = world.sweep()
    assert path.exists() and (done.dirs_removed, done.dirs_left) == (0, 1) and world.rows() == []


# --------------------------------------------------------------------------- bounded

def test_a_pass_removes_at_most_its_cap_oldest_first_and_the_rest_drain_over_later_passes(world, monkeypatch):
    monkeypatch.setattr(dvd, "MAX_PER_PASS", 2)
    made = [world.deleted(spent=LONG_AGO - timedelta(minutes=n)) for n in range(5)]
    oldest_first = [str(vid) for vid, _ in reversed(made)]
    counts = []
    for _ in range(3):
        done = world.sweep()
        counts.append((done.dirs_removed, done.dirs_waiting))
    assert counts == [(2, 3), (2, 1), (1, 0)]
    assert world.asked == oldest_first
    assert list(world.root.iterdir()) == []


def test_directories_the_gate_keeps_do_not_count_against_the_cap(world, monkeypatch):
    """Kept directories first in the order (two held, one whose removal fails) never keep the others waiting: a pass
    counts its removals against the cap, not what it asks the gate about."""
    from app.services import vault_service
    monkeypatch.setattr(dvd, "MAX_PER_PASS", 2)
    held = [world.deleted(spent=LONG_AGO - timedelta(minutes=30 + n)) for n in range(2)]
    stuck = world.deleted(spent=LONG_AGO - timedelta(minutes=20))
    free = [world.deleted(spent=LONG_AGO - timedelta(minutes=n)) for n in range(2)]
    db = world.make()
    for vid, _path in held:
        db.add(m.LegalHoldVault(case_id=uuid.uuid4(), vault_id=vid, placed_by_username="a"))
    db.commit()
    db.close()
    real_rmtree = shutil.rmtree

    def rmtree(path, *a, **k):
        if Path(path) == stuck[1]:
            raise PermissionError("in use")
        return real_rmtree(path, *a, **k)

    # The vault service's own name for the module, not the module: the fixture's clean-up uses shutil.rmtree too.
    monkeypatch.setattr(vault_service, "shutil", SimpleNamespace(rmtree=rmtree))
    done = world.sweep()
    assert (done.dirs_removed, done.dirs_left, done.dirs_waiting) == (2, 3, 0)
    assert world.asked == [str(vid) for vid, _ in reversed(held)] + [str(stuck[0])] + [
        str(vid) for vid, _ in reversed(free)]
    assert all(path.exists() for _, path in held + [stuck]) and not any(path.exists() for _, path in free)


def test_the_pass_time_bounds_how_many_directories_it_asks_the_gate_about(world):
    """With nothing removed, the cap never stops a pass; its time does."""
    made = [world.deleted(spent=LONG_AGO - timedelta(minutes=n)) for n in range(5)]
    db = world.make()
    for vid, _path in made:
        db.add(m.LegalHoldVault(case_id=uuid.uuid4(), vault_id=vid, placed_by_username="a"))
    db.commit()
    db.close()
    p = retention.Pass(world.make, now=NOW, batch_rows=100, budget_seconds=60)
    left = iter([True, True, True])
    p.time_left = lambda: next(left, False)
    done = dvd.sweep(p)
    assert len(world.asked) == 3
    assert (done.dirs_removed, done.dirs_left, done.dirs_waiting) == (0, 3, 2)
    assert all(path.exists() for _, path in made)


def test_the_default_cap_is_a_fixed_hundred():
    assert dvd.MAX_PER_PASS == 100 and dvd.GRACE == timedelta(hours=1)


def test_a_pass_whose_time_is_up_hands_nothing_to_the_gate(world):
    _vid, path = world.deleted()
    done = world.sweep(budget=0.0)
    assert path.exists() and world.asked == [] and (done.dirs_removed, done.dirs_waiting) == (0, 1)


# --------------------------------------------------------------------------- where it runs

def test_it_is_the_pruners_last_job_and_the_hold_switch_does_not_stop_it():
    assert retention.JOBS[-1].name == "deleted_vault_dirs" and retention.JOBS[-1].held is False
    assert retention.JOBS[-1].run is retention.sweep_deleted_vault_dirs


def test_the_sftp_server_never_runs_it():
    """Only one process sweeps: the pruner runs in the web process only, under its lock (test_retention.py:
    test_only_the_web_process_starts_the_pruner, test_two_runners_at_once_means_one_works and
    test_on_postgres_the_runner_holds_an_advisory_lock_on_its_own_connection; on PostgreSQL,
    test_deleted_vault_dirs_pg.py: test_while_another_runner_holds_the_lock_a_pass_removes_nothing)."""
    for path in (ROOT / "app" / "sftp").rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        assert "deleted_vault_dirs" not in source and "retention" not in source, path
