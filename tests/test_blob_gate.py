"""The blob gate: no committed blob a legal hold keeps is destroyed (app/services/vault_service.py, _destroy_blobs).

Every destruction of a committed blob goes through VaultService._destroy_blobs (and a deleted vault's directory
through _destroy_vault_dir), which asks the kept table first and skips what a hold keeps, before secure_delete and
before delete_file's fallback overwrite. When it cannot ask, it destroys nothing. Each path is driven here against a
real (SQLite) database: delete_file, its fallback after an injected secure_delete failure, a same-name
replacement's _remove_blobs, the expiry sweep, and a vault's deletion. On SQLite no trigger fills the kept table, so
each test writes the kept row the trigger would have written; test_kept_tables_live.py has the trigger.

And the static half: every unlink, rmtree, os.remove, rmdir and secure_delete call in the application is
classified (a committed-blob destroyer, which must be the gate; upload staging; a new blob no committed row points
to; not vault content). A call that is in no class fails, so a new deletion path cannot bypass the gate unseen.
"""
import ast
import re
import tempfile
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import kept_tables  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent

# --------------------------------------------------------------------------- the classification

# (file, enclosing function) -> the destructive calls in it, by the callee's text, and why each may destroy.
GATE = "the gate: a committed blob, after the kept table is asked"
STAGING = "upload staging: never a committed blob"
NOT_CONTENT = "not vault content"
SECURE_DELETE = "secure_delete itself"

CLASSIFIED = {
    ("app/services/vault_service.py", "VaultService._destroy"): (
        ["self.encrypted_storage.secure_delete", "blob.unlink", "blob.unlink"], GATE),
    ("app/services/vault_service.py", "VaultService.vault_dir_removal.remove"): (["shutil.rmtree"], GATE),
    # static-gzip/, the copies of the web app's own files: made afresh as the image is built, never by the vault.
    ("app/core/page_files.py", "pack"): (["shutil.rmtree"], NOT_CONTENT),
    ("app/api/api_server.py", "_receiver_store_piece"): (["hash_path.unlink", "tmp_path.unlink"], STAGING),
    ("app/api/api_server.py", "upload_chunk"): (["hash_path.unlink", "tmp_path.unlink"], STAGING),
    # The folder of an upload that has ended: its finish, a cancel, a finish that failed, the clean-up.
    ("app/core/upload_pieces.py", "remove_now"): (["os.unlink", "shutil.rmtree"], STAGING),
    ("app/services/streaming_upload.py", "receive_bounded"): (["dest_path.unlink"], STAGING),
    ("app/services/streaming_upload.py", "StreamingUploadContext.__exit__"): (["path.unlink"], STAGING),
    # A file nobody finished writing: it never got the name a row could have.
    ("app/core/part_files.py", "_sweep_folder"): (["os.unlink"], STAGING),
    ("app/core/part_files.py", "sweep"): (["os.unlink"], NOT_CONTENT),           # an empty mark
    ("app/core/part_files.py", "_across"): (["os.unlink", "os.unlink"], STAGING),
    ("app/core/upload_chunk_crypto.py", "seal_stream_to_file"): (["dest_path.unlink"], STAGING),
    ("app/sftp/sftp_server.py", "VaultSFTPHandle.close"): (["os.remove"], STAGING),
    ("app/sftp/sftp_server.py", "_sweep_sftp_tmp"): (["f.unlink"], STAGING),
    # A failed write's temporary file, a new image the setting never came to name, and the slot's old one.
    ("app/api/api_server.py", "upload_brand_asset"): (["os.remove"] * 3, NOT_CONTENT),
    ("app/api/api_server.py", "reset_brand_asset"): (["os.remove"], NOT_CONTENT),
    ("app/core/admin_password_hygiene.py", "scrub_bootstrap_password_source"): (["os.remove"], NOT_CONTENT),
    ("app/core/health.py", "check_storage_status"): (["os.remove"], NOT_CONTENT),
    # The audit chain's head record: the temporary file a failed write leaves, and the restore mark once accepted;
    # and an SFTP host key's temporary copy (once the key has its path, or when it could not be synced), and a key
    # created at its path that could not be written whole.
    ("app/core/audit_head_record.py", "_write_file"): (["os.unlink"], NOT_CONTENT),
    ("app/core/audit_head_record.py", "remove_mark"): (["os.unlink"], NOT_CONTENT),
    ("app/sftp/host_key.py", "generate_ed25519_host_key"): (["os.unlink"], NOT_CONTENT),
    ("app/sftp/host_key.py", "_write_in_place"): (["os.unlink"], NOT_CONTENT),
    ("app/services/encrypted_file_storage.py", "EncryptedFileStorage.secure_delete"): (
        ["storage_path.unlink", "storage_path.unlink"], SECURE_DELETE),
    # The administration on demand's run directory under /tmp (app/core/admin_on_demand.py): made afresh at the
    # launcher's start, the requests it takes, a partial one left over, the serving mark of a run that ended.
    ("app/core/admin_on_demand.py", "prepare_run_dir"): (["shutil.rmtree", "os.unlink"], NOT_CONTENT),
    ("app/core/admin_on_demand.py", "write_whole"): (["os.unlink"], NOT_CONTENT),
    ("app/core/admin_on_demand.py", "withdraw_request"): (["os.unlink"], NOT_CONTENT),
    ("app/core/admin_on_demand.py", "Supervisor._clear"): (["os.unlink"], NOT_CONTENT),
    ("app/core/admin_on_demand.py", "Supervisor._take_requests"): (["os.unlink"], NOT_CONTENT),
    ("app/core/admin_on_demand.py", "Supervisor._drop_if_old"): (["os.unlink"], NOT_CONTENT),
    ("app/core/admin_on_demand.py", "Supervisor._handle"): (["os.unlink"], NOT_CONTENT),
    ("app/core/admin_on_demand.py", "Supervisor._is_a_request_file"): (["os.rmdir", "os.unlink"], NOT_CONTENT),
    # A detection marked expected that names a deleted account: the module's own remove() deletes its database row
    # and writes its audit row; no file.
    ("app/core/tripwire_expected.py", "drop_for_account"): (["remove"], NOT_CONTENT),
    # The certificates for the database and the cache (app/core/internal_tls.py, run on the host's tls/ folder): the
    # temporary file a failed write leaves, and the ones a run stopped between writing and moving left.
    ("app/core/internal_tls.py", "_write"): (["os.remove"], NOT_CONTENT),
    ("app/core/internal_tls.py", "_sweep"): (["os.remove"], NOT_CONTENT),
    # The notes of deletions under way (app/core/removal_notes.py). The files they name go through the gate.
    ("app/core/removal_notes.py", "_remove"): (["os.unlink"], NOT_CONTENT),
    # A vault that keeps no addresses: the mark beside the log files that they were cleaned, and the socket its processes
    # share the key of the counts by place over, which the start before left.
    ("app/core/address_text.py", "clean_log_files"): (["os.unlink"], NOT_CONTENT),
    ("app/core/addresses.py", "_listen"): (["path.unlink"], NOT_CONTENT),
}

DESTRUCTIVE = {"unlink", "rmtree", "secure_delete", "rmdir", "removedirs"}


def _is_destructive(call: ast.Call) -> bool:
    func = call.func
    if isinstance(func, ast.Attribute):
        if func.attr in DESTRUCTIVE:
            return True
        # os.remove; a list's or a set's .remove is not a file's.
        return func.attr == "remove" and isinstance(func.value, ast.Name) and func.value.id == "os"
    return isinstance(func, ast.Name) and func.id in DESTRUCTIVE | {"remove"}


def destructive_calls(source: str) -> dict:
    """{enclosing function's dotted name: [callee text, ...]} of every destructive call in ``source``."""
    found = {}

    def visit(node, scope):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                visit(child, scope + [child.name])
                continue
            if isinstance(child, ast.Call) and _is_destructive(child):
                found.setdefault(".".join(scope) or "<module>", []).append(ast.unparse(child.func))
            visit(child, scope)

    visit(ast.parse(source), [])
    return found


def _all_calls() -> dict:
    out = {}
    for path in sorted((ROOT / "app").rglob("*.py")):
        rel = path.relative_to(ROOT).as_posix()
        for scope, calls in destructive_calls(path.read_text(encoding="utf-8")).items():
            out[(rel, scope)] = calls
    return out


def test_the_scan_finds_each_kind_of_call_and_ignores_a_lists_remove():
    source = ("import os, shutil\n"
              "def a(p, items):\n"
              "    p.unlink()\n    shutil.rmtree(p)\n    os.remove(p)\n    items.remove(1)\n"
              "class S:\n"
              "    def b(self, p):\n        self.store.secure_delete(p)\n        p.rmdir()\n")
    assert destructive_calls(source) == {"a": ["p.unlink", "shutil.rmtree", "os.remove"],
                                         "S.b": ["self.store.secure_delete", "p.rmdir"]}


def test_every_destructive_call_is_classified():
    found = _all_calls()
    unclassified = {k: v for k, v in found.items() if k not in CLASSIFIED}
    assert not unclassified, (
        "a call that deletes files is in no class: if it can destroy a committed blob, route it through "
        f"VaultService._destroy_blobs; otherwise classify it here: {unclassified}")
    for key, (calls, _why) in CLASSIFIED.items():
        assert sorted(found.get(key, [])) == sorted(calls), (key, found.get(key))


def test_the_committed_blob_destroyers_ask_the_kept_table_before_destroying():
    source = (ROOT / "app" / "services" / "vault_service.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    methods = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    removal = ast.unparse(methods["vault_dir_removal"])
    assert removal.index("kept_tables.vault_keeps(") < removal.index("rmtree(")
    # _destroy is given only what _what_no_hold_keeps let go, by the three that call it.
    assert "kept_tables.kept_rows(" in ast.unparse(methods["_what_no_hold_keeps"])
    destroyers = {name: ast.unparse(n) for name, n in methods.items() if "self._destroy," in ast.unparse(n)
                  or "self._destroy(" in ast.unparse(n)}
    assert set(destroyers) == {"_destroy_blobs", "deletion_of_file", "removal_of"}
    removal_notes = (ROOT / "app" / "core" / "removal_notes.py").read_text(encoding="utf-8")
    asks = removal_notes.index("gone, _kept, _paths = _gate(db)._what_no_hold_keeps(free)")
    assert asks < removal_notes.index("for rel in gone:") < removal_notes.index("service._destroy([rel], ")
    assert removal_notes.count("._destroy(") == 1
    for name, body in destroyers.items():
        assert re.search(r"gone, kept, \w+ = self\._what_no_hold_keeps\(.*?self\._destroy[(,] ?gone, ",
                         body, re.S), name
    # And every path that destroys a committed blob calls them: a file's deletion (above), the replacement's
    # _remove_blobs, the expiry sweep and the vault's deletion.
    for name, gate in (("delete_file", "deletion_of_file("), ("_remove_blobs", "_destroy_blobs("),
                       ("cleanup_expired_files", "_destroy_blobs("), ("delete_vault", "_destroy_vault_dir("),
                       ("_destroy_vault_dir", "self.vault_dir_removal(")):
        assert gate in ast.unparse(methods[name]), name
    # The gate's second half (the removal) is made only once its first half has found nothing kept: every return
    # before it returns None, and it is the one function given back.
    gate = methods["vault_dir_removal"]
    inner = [n for n in gate.body if isinstance(n, ast.FunctionDef)]
    assert [n.name for n in inner] == ["remove"]
    removal_returns = set(map(id, ast.walk(inner[0])))
    returns = sorted((r.lineno, ast.unparse(r.value)) for r in ast.walk(gate)
                     if isinstance(r, ast.Return) and id(r) not in removal_returns)
    assert [value for _line, value in returns] == ["None", "None", "remove"], returns
    assert gate.body[-1] is not inner[0] and returns[-1][0] == gate.body[-1].lineno


# The callers outside the vault service that remove a deleted vault's directory, each through the gate and with no
# destructive call of its own in its module (a call of its own would also be unclassified above): the server's
# operator deleting a person, and the pruner's job over the directories deleted vaults left.
GATED_CALLERS = {("app/core/deleted_vault_dirs.py", "sweep"): "._destroy_vault_dir(",
                 ("app/core/host_accounts.py", "delete_person"): ".remove_vault_dir("}


def test_the_callers_that_remove_a_deleted_vaults_directory_go_through_the_gate():
    found = _all_calls()
    for (rel, name), gate in GATED_CALLERS.items():
        tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
        functions = {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        assert gate in ast.unparse(functions[name]), (rel, name)
        assert not [k for k in found if k[0] == rel], (rel, [k for k in found if k[0] == rel])
    source = (ROOT / "app" / "services" / "vault_service.py").read_text(encoding="utf-8")
    methods = {n.name: n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.FunctionDef)}
    assert "self._destroy_vault_dir(" in ast.unparse(methods["remove_vault_dir"])


def test_the_delete_route_removes_its_vaults_directory_through_the_gate():
    """The delete route asks the gate's first half and runs only what it gave back (off the event loop:
    tests/test_off_loop_callers.py), with no destructive call of its own."""
    tree = ast.parse((ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8"))
    route = [n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == "delete_vault"]
    assert len(route) == 1
    body = ast.unparse(route[0])
    assert "removal = vault_service.vault_dir_removal(vault_id)" in body
    assert "off_loop.run_removal_to_end(removal)" in body
    assert not [k for k in _all_calls() if k[0] == "app/api/api_server.py" and k[1] == "delete_vault"]


# --------------------------------------------------------------------------- the gate, driven

class _Allow:
    def require_vault_permission(self, *_a, **_k):
        return None


@pytest.fixture
def world():
    from _kept_db import kept_database
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, kept_database() as (make, _engine):
        root = Path(tmp) / "storage"
        root.mkdir()
        db = make()
        owner = m.User(id=uuid.uuid4(), username=f"o{uuid.uuid4().hex[:6]}", password_hash="x",
                       role=m.RoleEnum.USER, is_active=True)
        vault = m.Vault(id=uuid.uuid4(), name="v", owner_id=owner.id, expire_files_after_days=1,
                        expire_files_unit="days")
        db.add_all([owner, vault])
        db.commit()
        yield _World(db, root, owner, vault)
        db.close()


class _World:
    def __init__(self, db, root, owner, vault):
        self.db, self.root, self.owner, self.vault = db, root, owner, vault

    def service(self, *, secure_delete=None):
        from app.services.encrypted_file_storage import EncryptedFileStorage
        from app.services.vault_service import VaultService
        svc = VaultService.__new__(VaultService)
        svc.db, svc.storage_path, svc.permission_service = self.db, self.root, _Allow()
        svc.encrypted_storage = EncryptedFileStorage(self.root)
        if secure_delete is not None:
            svc.encrypted_storage.secure_delete = secure_delete
        return svc

    def blob(self, content=b"evidence"):
        rel = f"{self.vault.id}/{uuid.uuid4()}.enc"
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return rel

    def file(self, rel, **kw):
        f = m.File(id=uuid.uuid4(), vault_id=self.vault.id, size_bytes=8, storage_path=rel, **kw)
        self.db.add(f)
        self.db.commit()
        return f

    def keep(self, rel, file_id=None):
        """The row the database's trigger writes when a held vault's file is deleted."""
        self.db.add(m.HeldFile(id=file_id or uuid.uuid4(), vault_id=self.vault.id, storage_path=rel, size_bytes=8,
                               kept_reason="deleted", kept_at=datetime.utcnow()))
        self.db.commit()


def test_the_gate_destroys_what_no_hold_keeps_and_leaves_what_one_does(world):
    kept, gone = world.blob(), world.blob()
    world.keep(kept)
    out = world.service()._destroy_blobs([kept, gone])
    assert out == [kept]
    assert (world.root / kept).read_bytes() == b"evidence"
    assert not (world.root / gone).exists()


def test_a_kept_blob_is_recorded_as_kept(world):
    kept = world.blob()
    file_id = uuid.uuid4()
    world.keep(kept, file_id)
    world.service()._destroy_blobs([kept])
    rows = world.db.query(m.AuditLog).filter(m.AuditLog.action == "held_file_kept").all()
    assert [r.resource_id for r in rows] == [str(file_id)]


def test_when_the_kept_table_cannot_be_asked_nothing_is_destroyed(world, monkeypatch):
    a, b = world.blob(), world.blob()

    def broken(db, paths):
        raise RuntimeError("the database went away")

    monkeypatch.setattr(kept_tables, "kept_rows", broken)
    assert world.service()._destroy_blobs([a, b]) == [a, b]
    assert (world.root / a).exists() and (world.root / b).exists()


def _fail_the_transaction(world):
    """Leave the session's transaction failed, as an error inside an upload's finalize leaves it before the
    route's own rollback: a duplicate primary key on flush."""
    dup = uuid.uuid4()
    world.db.add(m.File(id=dup, vault_id=world.vault.id, size_bytes=1, storage_path="x1"))
    world.db.flush()
    world.db.expunge_all()
    world.db.add(m.File(id=dup, vault_id=world.vault.id, size_bytes=1, storage_path="x2"))
    with pytest.raises(Exception):
        world.db.flush()


def test_a_failed_uploads_new_blob_goes_although_its_transaction_had_failed(world):
    """/complete's error path removes the upload's new, never-committed blob before it rolls the session back:
    the check is asked again after a rollback, so the blob goes (nothing else would ever remove it)."""
    new_blob = world.blob(b"a new upload that failed")
    _fail_the_transaction(world)
    assert world.service()._remove_blobs([new_blob]) is None
    assert not (world.root / new_blob).exists()
    assert world.db.query(m.File).filter(m.File.storage_path.in_(["x1", "x2"])).count() == 0, "rolled back"


def test_after_a_failed_transaction_a_kept_blob_still_stays(world):
    kept, gone = world.blob(), world.blob()
    world.keep(kept)
    _fail_the_transaction(world)
    assert world.service()._destroy_blobs([kept, gone]) == [kept]
    assert (world.root / kept).read_bytes() == b"evidence" and not (world.root / gone).exists()


def test_when_the_check_fails_again_after_the_rollback_nothing_is_destroyed(world, monkeypatch):
    a = world.blob()
    asked = []

    def broken(db, paths):
        asked.append(list(paths))
        raise RuntimeError("the database went away")

    monkeypatch.setattr(kept_tables, "kept_rows", broken)
    assert world.service()._destroy_blobs([a]) == [a]
    assert (world.root / a).exists() and len(asked) == 2, "asked once more after the rollback, then kept"


def test_delete_file_leaves_a_kept_blob_and_destroys_another(world):
    kept_rel, gone_rel = world.blob(), world.blob()
    kept_file, gone_file = world.file(kept_rel), world.file(gone_rel)
    world.keep(kept_rel, kept_file.id)
    svc = world.service()
    svc.delete_file(kept_file.id, world.owner)
    svc.delete_file(gone_file.id, world.owner)
    assert (world.root / kept_rel).read_bytes() == b"evidence"
    assert not (world.root / gone_rel).exists()


def test_delete_files_fallback_after_a_secure_delete_failure_never_reaches_a_kept_blob(world):
    kept_rel, gone_rel = world.blob(), world.blob()
    kept_file, gone_file = world.file(kept_rel), world.file(gone_rel)
    world.keep(kept_rel, kept_file.id)
    attempts = []

    def failing(path):
        attempts.append(path.name)
        raise OSError("device busy")

    svc = world.service(secure_delete=failing)
    svc.delete_file(kept_file.id, world.owner)
    svc.delete_file(gone_file.id, world.owner)
    assert attempts == [Path(gone_rel).name], "secure_delete is not even tried on a kept blob"
    assert (world.root / kept_rel).read_bytes() == b"evidence"
    assert not (world.root / gone_rel).exists(), "the fallback still destroys a blob no hold keeps"


class _Disk:
    """What reached the disk, in order, from the moment it is made: each os.fsync of a file (its inode and its
    size at that moment), each unlink under the storage root (the file's name), and each commit of the world's
    session. With ``fail``, a file's sync fails as a disk that cannot write fails it."""

    def __init__(self, world, monkeypatch, *, fail=False):
        import errno
        import os
        import stat
        from sqlalchemy import event
        self.events = []
        real_fsync, real_unlink = os.fsync, Path.unlink

        def fsync(fd):
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode):
                if fail:
                    raise OSError(errno.EIO, "Input/output error")
                self.events.append(("file", st.st_ino, st.st_size))
            return real_fsync(fd)

        def unlink(path, *a, **k):
            if Path(path).is_relative_to(world.root):
                self.events.append(("unlink", Path(path).name))
            return real_unlink(path, *a, **k)

        monkeypatch.setattr(os, "fsync", fsync)
        monkeypatch.setattr(Path, "unlink", unlink)
        event.listen(world.db, "after_commit", lambda _session: self.events.append(("commit",)))


def _secure_delete_fails(path):
    raise OSError("device busy")


def test_delete_files_fallback_overwrite_is_on_the_disk_before_the_blob_is_unlinked(world, monkeypatch):
    """What is about to go is noted; the row's deletion commits; then the fallback overwrites the blob, syncs the whole overwrite, and
    only then unlinks it: the unlink can never reach the disk ahead of the overwrite."""
    rel = world.blob(b"evidence of a deleted file")
    f = world.file(rel)
    inode, size = (world.root / rel).stat().st_ino, (world.root / rel).stat().st_size
    disk = _Disk(world, monkeypatch)
    world.service(secure_delete=_secure_delete_fails).delete_file(f.id, world.owner)
    noted, *then = disk.events
    assert noted[0] == "file" and noted[1] != inode, "the note is on the disk before the commit"
    assert then == [("commit",), ("file", inode, size), ("unlink", Path(rel).name)]
    assert not (world.root / rel).exists()
    assert world.db.query(m.File).filter(m.File.id == f.id).count() == 0


def test_a_fallback_overwrite_whose_sync_fails_still_removes_the_blob_and_says_so(world, monkeypatch):
    """The row's deletion has committed, so a failed sync of the overwrite raises nothing into the request: it is
    logged as the fallback's failure, and the blob is still unlinked, as the fallback's last resort."""
    import app.services.vault_service as vs
    logged = []
    monkeypatch.setattr(vs, "safe_event", lambda code, *a, **k: logged.append(code))
    rel = world.blob()
    f = world.file(rel)
    disk = _Disk(world, monkeypatch, fail=True)
    assert world.service(secure_delete=_secure_delete_fails).delete_file(f.id, world.owner) is None
    assert logged == ["blob.secure-delete.failed-using-fallback", "blob.fallback-delete.failed"]
    assert disk.events == [("commit",), ("unlink", Path(rel).name)]
    assert not (world.root / rel).exists()


def test_a_kept_blob_is_neither_overwritten_nor_synced_nor_unlinked(world, monkeypatch):
    rel = world.blob()
    f = world.file(rel)
    world.keep(rel, f.id)
    inode = (world.root / rel).stat().st_ino
    disk = _Disk(world, monkeypatch)
    world.service(secure_delete=_secure_delete_fails).delete_file(f.id, world.owner)
    assert [e for e in disk.events if e[0] == "unlink" or inode in e] == []
    assert (world.root / rel).read_bytes() == b"evidence"


def test_a_blob_that_will_not_go_is_logged_under_its_paths_own_code(world, monkeypatch):
    import app.services.vault_service as vs
    logged = []
    monkeypatch.setattr(vs, "safe_event", lambda code, *a, **k: logged.append(code))

    def failing(path):
        raise OSError("device busy")

    past = datetime.utcnow() - timedelta(days=2)
    replaced, swept, plain = world.blob(), world.blob(), world.blob()
    world.file(swept, expires_at=past)
    svc = world.service(secure_delete=failing)
    svc._remove_blobs([replaced])
    svc.cleanup_expired_files()
    svc._destroy_blobs([plain])
    assert logged == ["blob.replace-cleanup.failed", "expired-blob.remove.failed", "blob.remove.failed"]
    for rel in (replaced, swept, plain):
        assert (world.root / rel).exists(), "left as an orphan, not retried"


def test_a_replacements_old_blob_is_kept_when_a_hold_keeps_it(world):
    kept, gone = world.blob(), world.blob()
    world.keep(kept)
    world.service()._remove_blobs([kept, gone])
    assert (world.root / kept).exists() and not (world.root / gone).exists()


def test_the_expiry_sweep_leaves_a_kept_blob(world):
    past = datetime.utcnow() - timedelta(days=2)
    kept_rel, gone_rel = world.blob(), world.blob()
    kept_file = world.file(kept_rel, expires_at=past)
    world.file(gone_rel, expires_at=past)
    world.keep(kept_rel, kept_file.id)
    swept = world.service().cleanup_expired_files()
    assert len(swept) == 2
    assert (world.root / kept_rel).read_bytes() == b"evidence"
    assert not (world.root / gone_rel).exists()


def test_a_deleted_vaults_directory_stays_while_anything_of_it_is_kept(world):
    rel = world.blob()
    world.keep(rel)
    vault_dir = world.root / str(world.vault.id)
    world.service()._destroy_vault_dir(world.vault.id)
    assert vault_dir.exists()
    world.db.query(m.HeldFile).delete()
    world.db.commit()
    world.service()._destroy_vault_dir(world.vault.id)
    assert not vault_dir.exists()


def test_a_deleted_vaults_directory_stays_while_a_hold_stands_on_it(world):
    world.blob()
    world.db.add(m.LegalHoldVault(case_id=uuid.uuid4(), vault_id=world.vault.id, placed_by_username="a"))
    world.db.commit()
    assert world.service()._destroy_vault_dir(world.vault.id) is False
    assert (world.root / str(world.vault.id)).exists()


def test_delete_vault_removes_its_directory_through_the_gate(world, monkeypatch):
    world.blob()
    asked = []
    real = kept_tables.vault_keeps

    def spy(db, vault_id):
        asked.append(str(vault_id))
        return real(db, vault_id)

    monkeypatch.setattr(kept_tables, "vault_keeps", spy)
    world.service().delete_vault(world.vault.id, world.owner)
    assert asked == [str(world.vault.id)]
    assert not (world.root / str(world.vault.id)).exists()


def test_the_gates_removal_needs_no_database_and_is_given_only_when_nothing_is_kept(world):
    """vault_dir_removal asks the holds on the session and gives back a removal that uses no database (the delete
    route runs it in a thread, after its transaction ended); when a hold keeps the vault it gives back nothing."""
    world.blob()
    vault_dir = world.root / str(world.vault.id)
    world.db.add(m.LegalHoldVault(case_id=uuid.uuid4(), vault_id=world.vault.id, placed_by_username="a"))
    world.db.commit()
    assert world.service().vault_dir_removal(world.vault.id) is None
    world.db.query(m.LegalHoldVault).delete()
    world.db.commit()
    svc = world.service()
    removal = svc.vault_dir_removal(world.vault.id)

    used = []

    class _NoDatabase:
        # Noted rather than raised: what reads the kept tables takes an error for "no database here".
        def __getattr__(self, name):
            used.append(name)
            raise AttributeError(name)

    svc.db = _NoDatabase()
    assert removal() is True and not vault_dir.exists()
    assert removal() is False, "a directory already gone is not removed twice"
    assert used == [], f"the removal used the database: {used}"


def test_when_the_vault_cannot_be_checked_its_directory_stays(world, monkeypatch):
    world.blob()

    def broken(db, vault_id):
        raise RuntimeError("the database went away")

    monkeypatch.setattr(kept_tables, "vault_keeps", broken)
    assert world.service()._destroy_vault_dir(world.vault.id) is False
    assert (world.root / str(world.vault.id)).exists()


def test_a_stand_in_session_without_a_database_keeps_nothing():
    class _NoBind:
        def get_bind(self):
            raise RuntimeError("no database")

    assert kept_tables.kept_rows(_NoBind(), ["a"]) == []
    assert kept_tables.vault_keeps(_NoBind(), uuid.uuid4()) is False
