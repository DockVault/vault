"""The three decoys (app/core/tripwire_decoys.py): the variable setup writes to .env (dockvault.py), the row the start
puts in its table, and the file the container's entrypoint puts on the storage volume (docker-entrypoint.py).

  * the three files derive each value as app/core/tripwire_canary.py does, frozen, for an ASCII key and another key;
    they name each decoy, its epoch and the file alike;
  * every decoy is armed, and each value put in place (the .env line, the row, the file) is found by the matcher the
    vault builds of them;
  * each is stable across restarts: the same key writes the same .env line, the row is written once and then left
    alone, the file is written once and then left alone;
  * a missing table, a table that cannot be written and no key leave that decoy not in place, never stop the start,
    and leave the others armed;
  * the file is never written through a link or over a folder; the cleanup of upload pieces never sees it;
  * update never copies the variable from .env.example, the vault reads it nowhere, and a restore installs it with
    the rest of the backup's .env, byte for byte;
  * putting the decoys in place records no data requirement, so an earlier release starts as before;
  * no value reaches the output, the error output or a log.

tests/test_tripwire_decoys_pg.py runs the row's part on PostgreSQL.
"""
import ast
import hashlib
import hmac
import importlib.util
import inspect
import logging
import os
import stat
import textwrap
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from app.core import tripwire_canary as C  # noqa: E402
from app.core import tripwire_decoys as D  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

SECRET = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="     # a well-formed Fernet key of the bytes 0 to 31
OTHER_SECRET = "clé-κλειδί-ü "   # not ASCII, ends in a space: kept as written

# Derived from SECRET by the code as first written. A change here changes every decoy already put in place.
FROZEN = {
    "env-variable": "5ac98f61d8285d6ff814d0a8dc34d443",
    "database-row": "51bc16ef8c5a04daa386147996a3b25b",
    "storage-file": "95eba6b157c7042bb38e39e60956b35b",
}
FROZEN_OTHER = {
    "env-variable": "614e64757c05b0ebb0322443c312c895",
    "storage-file": "e6385ad1e9cc5679a58382f63247c084",
}
# The file's bytes under SECRET, as the entrypoint first wrote them.
FROZEN_FILE = b"[offsite-backup]\naccess_key = vault-backup\nsecret_key = 95eba6b157c7042bb38e39e60956b35b\n"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EP = _load("dockvault_entrypoint_decoys", ROOT / "docker-entrypoint.py")
DV = _load("dockvault_decoys", ROOT / "dockvault.py")


def _reference(secret: str, decoy_id: str, epoch: int) -> str:
    """RFC 5869 and RFC 2104 with the standard library, apart from the three files under test."""
    prk = hmac.new(bytes(32), secret.encode("utf-8"), hashlib.sha256).digest()
    key = hmac.new(prk, b"dockvault/canary-key/v1" + bytes([1]), hashlib.sha256).digest()
    message = b"dockvault/canary/v1/" + f"{decoy_id}/{epoch}".encode("ascii")
    return hmac.new(key, message, hashlib.sha256).digest()[:16].hex()


def _values(secret=SECRET):
    return {decoy_id: _reference(secret, decoy_id, D.EPOCH) for decoy_id, _epoch in D.armed()}


def _all_needles(secret=SECRET):
    return [n.value for decoy_id, epoch in D.armed() for n in C.needles(decoy_id, epoch, C.decoy_key(secret))]


def _engine(tmp_path, *tables, name="vault.sqlite"):
    engine = create_engine(f"sqlite:///{tmp_path / name}")
    if tables:
        m.Base.metadata.create_all(engine, tables=[t.__table__ for t in tables])
    return engine


@contextmanager
def _writes(engine):
    """The statements that change the database, while the block runs."""
    seen = []

    def record(_conn, _cursor, statement, *_a):
        if statement.lstrip().split(None, 1)[0].upper() in ("INSERT", "UPDATE", "DELETE", "CREATE", "DROP"):
            seen.append(statement)
    event.listen(engine, "before_cursor_execute", record)
    try:
        yield seen
    finally:
        event.remove(engine, "before_cursor_execute", record)


# ---- the derivation, in the three files ----------------------------------------------------------------------------

def test_the_three_files_derive_each_value_as_the_vault_does():
    key = C.decoy_key(SECRET)
    for decoy_id, value in FROZEN.items():
        assert C.token(decoy_id, D.EPOCH, key) == value == _reference(SECRET, decoy_id, D.EPOCH), decoy_id
        assert EP._decoy_value(SECRET, decoy_id, D.EPOCH) == value, decoy_id
        assert DV.decoy_value(SECRET, decoy_id, D.EPOCH) == value, decoy_id
    other = C.decoy_key(OTHER_SECRET)
    for decoy_id, value in FROZEN_OTHER.items():
        assert C.token(decoy_id, D.EPOCH, other) == value == _reference(OTHER_SECRET, decoy_id, D.EPOCH)
        assert EP._decoy_value(OTHER_SECRET, decoy_id, D.EPOCH) == value
        assert DV.decoy_value(OTHER_SECRET, decoy_id, D.EPOCH) == value
    assert DV.decoy_value(SECRET) == FROZEN["env-variable"]                 # its defaults: the .env decoy
    assert EP._decoy_text(FROZEN["storage-file"]).encode("ascii") == FROZEN_FILE
    for blank in (None, "", "   "):
        assert DV.decoy_value(blank) is None


def test_the_three_files_name_each_decoy_alike():
    assert [d.id for d in D.DECOYS] == ["env-variable", "database-row", "storage-file"]
    assert D.armed() == (("env-variable", 1), ("database-row", 1), ("storage-file", 1))
    assert (DV.DECOY_ENV_KEY, DV.DECOY_ENV_ID, DV.DECOY_EPOCH) == (D.ENV_NAME, D.ENV_VARIABLE.id, D.EPOCH)
    assert (EP._DECOY_NAME, EP._DECOY_ID, EP._DECOY_EPOCH) == (D.FILE_NAME, D.STORAGE_FILE.id, D.EPOCH)
    assert (EP._DECOY_KEY_INFO, EP._DECOY_PREFIX) == (C.KEY_INFO, C.TOKEN_PREFIX)
    for decoy in D.DECOYS:
        C.token(decoy.id, D.EPOCH, bytes(32))             # each id is one a detection may record
    # The volume the entrypoint writes to is the one the compose files mount the vault's storage on.
    compose = (ROOT / "deploy" / "docker-compose.secure.yml").read_text(encoding="utf-8")
    assert "vault_storage:" + EP._DECOY_DIR in compose


def test_the_file_goes_only_to_the_storage_volume(monkeypatch):
    volume = "/app/storage"
    for configured, expected in ((None, volume), ("./storage", volume), ("/app/storage/", volume), ("storage", volume),
                                 ("/data/storage", None), ("./other", None)):
        if configured is None:
            monkeypatch.delenv("FILE_STORAGE_PATH", raising=False)
        else:
            monkeypatch.setenv("FILE_STORAGE_PATH", configured)
        assert EP._decoy_dir() == expected, configured
    # In the root phase, after the volumes are appuser's and before the privilege drop.
    main = textwrap.dedent(inspect.getsource(EP.main))
    assert main.index("_fix_ownership(") < main.index("_plant_decoy_file(") < main.index("os.setuid(")
    assert "if _decoy_dir():" in main


# ---- armed and found -----------------------------------------------------------------------------------------------

def test_every_value_put_in_place_is_found_by_the_vaults_matcher(tmp_path, monkeypatch):
    """The .env line setup writes, the row the start writes and the file the entrypoint writes: each is found, as the
    decoy it is. A loader that skips a decoy leaves one of them not found."""
    found = D.matcher(SECRET)
    line = [x for x in DV.build_env_lines(_cfg()) if x.startswith(D.ENV_NAME + "=")]
    assert len(line) == 1
    hit = found.scan(line[0].encode("ascii"))
    assert hit is not None and (hit.decoy_id, hit.epoch) == ("env-variable", 1)

    engine = _engine(tmp_path, m.BackupCredentialDecoy)
    db = sessionmaker(bind=engine)()
    assert D.plant_table(db, SECRET) == D.PLANTED
    row = db.query(m.BackupCredentialDecoy).one()
    hit = found.scan(f"{row.label} {row.secret} {row.key_version}".encode("ascii"))
    assert hit is not None and hit.decoy_id == "database-row"
    db.close()

    monkeypatch.setenv("ENCRYPTION_KEY", SECRET)
    EP._plant_decoy_file(str(tmp_path))
    hit = found.scan((tmp_path / D.FILE_NAME).read_bytes())
    assert hit is not None and hit.decoy_id == "storage-file"
    assert sum(found.scan(v.encode("ascii")) is not None for v in _values().values()) == 3


def test_every_decoy_is_armed_whatever_load_found(tmp_path, monkeypatch):
    monkeypatch.setenv(D.ENV_NAME, "set by setup")
    engine = _engine(tmp_path)                        # no table at all
    db = sessionmaker(bind=engine)()
    loaded = D.load(db, storage_root=tmp_path, secret=SECRET)
    assert loaded.armed == D.armed()
    assert loaded.status == {"env-variable": D.NOT_READ, "database-row": D.NO_TABLE, "storage-file": D.ABSENT}
    assert D.describe(loaded) == "env-variable not read, database-row no table, storage-file absent"
    assert len(D.matcher(SECRET)) == len(set(_all_needles()))


def test_the_env_decoy_is_said_absent_when_its_variable_is_not_set(tmp_path, monkeypatch):
    """Update never writes the variable, and a setup that keeps an older .env keeps it as it was: then the decoy is
    not in place, and load says so rather than that setup wrote it."""
    monkeypatch.delenv(D.ENV_NAME, raising=False)
    loaded = D.load(sessionmaker(bind=_engine(tmp_path))(), storage_root=tmp_path, secret=SECRET)
    assert loaded.status["env-variable"] == D.ABSENT and D.env_status() == D.ABSENT
    monkeypatch.setenv(D.ENV_NAME, "set by setup")
    assert D.env_status() == D.NOT_READ


# ---- stable across restarts ----------------------------------------------------------------------------------------

def _cfg(**over):
    cfg = {"server_name": "localhost", "encryption_key": SECRET, "jwt_secret_key": "a" * 64,
           "vault_db_password": "b" * 32, "redis_password": "c" * 48, "admin_username": "admin",
           "admin_email": "a@example.com", "admin_password": "Strong-Pass-1234", "compose_profiles": "combined",
           "volume_prefix": "dvdecoy", "deployment_id": "dvdecoy"}
    cfg.update(over)
    return cfg


def test_setup_writes_the_line_last_from_the_key_and_changes_no_other_line(monkeypatch):
    lines = DV.build_env_lines(_cfg())
    assert lines[-1] == "%s='%s'" % (D.ENV_NAME, FROZEN["env-variable"])
    assert [x for x in lines if D.ENV_NAME in x] == [lines[-1]]
    assert DV.build_env_lines(_cfg()) == lines                            # the same key, the same line
    other = DV.build_env_lines(_cfg(encryption_key=OTHER_SECRET))
    assert other[-1] == "%s='%s'" % (D.ENV_NAME, FROZEN_OTHER["env-variable"])
    assert not any(D.ENV_NAME in x for x in DV.build_env_lines(_cfg(encryption_key="")))
    monkeypatch.setattr(DV, "decoy_value", lambda *_a, **_k: None)
    assert DV.build_env_lines(_cfg()) == lines[:-1]                       # every other line as before


def test_the_row_is_written_once_and_left_alone_after(tmp_path):
    engine = _engine(tmp_path, m.BackupCredentialDecoy)
    with _writes(engine) as seen:
        db = sessionmaker(bind=engine)()
        assert D.plant_table(db, SECRET) == D.PLANTED
        db.close()
    assert len(seen) == 1 and seen[0].lstrip().upper().startswith("INSERT"), seen
    for _restart in range(2):
        engine.dispose()
        engine = _engine(tmp_path)                    # a new process: a new engine on the same file
        with _writes(engine) as seen:
            db = sessionmaker(bind=engine)()
            assert D.plant_table(db, SECRET) == D.IN_PLACE
            db.close()
        assert seen == []
    db = sessionmaker(bind=engine)()
    rows = db.query(m.BackupCredentialDecoy).all()
    assert [(r.label, r.secret, r.key_version) for r in rows] == [(D.TABLE_LABEL, FROZEN["database-row"], 1)]
    # Changed by hand, it is put back; then left alone again.
    db.execute(text("UPDATE backup_credentials SET secret = 'changed'"))
    db.commit()
    assert D.plant_table(db, SECRET) == D.REPLACED
    assert db.query(m.BackupCredentialDecoy.secret).scalar() == FROZEN["database-row"]
    assert D.plant_table(db, SECRET) == D.IN_PLACE
    db.close()


def test_the_file_is_written_once_and_left_alone_after(tmp_path, monkeypatch):
    monkeypatch.setenv("ENCRYPTION_KEY", SECRET)
    path = tmp_path / D.FILE_NAME
    EP._plant_decoy_file(str(tmp_path))
    assert path.read_bytes() == FROZEN_FILE
    before = os.stat(path)
    old = time.time() - 3600
    os.utime(path, (old, old))
    marked = os.stat(path).st_mtime_ns
    EP._plant_decoy_file(str(tmp_path))                    # a restart: the same bytes, nothing written
    after = os.stat(path)
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, marked)
    assert sorted(p.name for p in tmp_path.iterdir()) == [D.FILE_NAME]    # no temporary file left
    assert D.file_status(tmp_path) == D.IN_PLACE
    path.write_bytes(b"something else\n")                 # changed: put back
    EP._plant_decoy_file(str(tmp_path))
    assert path.read_bytes() == FROZEN_FILE
    assert sorted(p.name for p in tmp_path.iterdir()) == [D.FILE_NAME]
    if os.name != "nt":
        assert os.stat(path).st_mode & 0o777 == 0o600


def test_no_key_writes_no_file(tmp_path, monkeypatch):
    monkeypatch.delenv("ENCRYPTION_KEY", raising=False)
    EP._plant_decoy_file(str(tmp_path))
    monkeypatch.setenv("ENCRYPTION_KEY", "   ")
    EP._plant_decoy_file(str(tmp_path))
    assert list(tmp_path.iterdir()) == [] and D.file_status(tmp_path) == D.ABSENT
    monkeypatch.setenv("ENCRYPTION_KEY", SECRET)
    EP._plant_decoy_file(str(tmp_path / "missing"))        # no such folder: nothing made
    assert list(tmp_path.iterdir()) == []


# ---- what never stops the start -------------------------------------------------------------------------------------

def test_a_missing_table_leaves_the_others_armed_and_the_session_usable(tmp_path):
    engine = _engine(tmp_path, m.BackupCredentialDecoy)
    with engine.begin() as c:
        c.execute(text("DROP TABLE backup_credentials"))
    db = sessionmaker(bind=engine)()
    with _writes(engine) as seen:
        assert D.plant_table(db, SECRET) == D.NO_TABLE
        loaded = D.load(db, storage_root=tmp_path, secret=SECRET)
    assert seen == []
    assert loaded.status["database-row"] == D.NO_TABLE and loaded.armed == D.armed()
    assert db.execute(text("SELECT 1")).scalar() == 1                    # the session is still usable
    db.close()


def test_a_table_that_cannot_be_written_rolls_back_and_says_so(tmp_path, monkeypatch, capsys):
    engine = _engine(tmp_path, m.BackupCredentialDecoy)
    db = sessionmaker(bind=engine)()
    rolled = []
    real_rollback = db.rollback

    def failing_commit():
        raise RuntimeError("disk full " + FROZEN["database-row"])
    monkeypatch.setattr(db, "commit", failing_commit)
    monkeypatch.setattr(db, "rollback", lambda: rolled.append(1) or real_rollback())
    assert D.plant_table(db, SECRET) == D.NOT_PLANTED
    assert rolled and db.query(m.BackupCredentialDecoy).count() == 0
    assert D.plant_table(db, "") == D.NO_KEY
    db.close()
    out = capsys.readouterr()
    assert FROZEN["database-row"] not in out.out + out.err


def test_the_start_runs_the_step_once_and_never_fails_on_it(tmp_path, monkeypatch, capsys):
    from app.api import api_server
    tree = ast.parse(textwrap.dedent(inspect.getsource(api_server.lifespan)))
    calls = [ast.unparse(n) for n in ast.walk(tree) if isinstance(n, ast.Call)
             and ast.unparse(n.func) == "tripwire_decoys.plant_at_start"]
    assert calls == ["tripwire_decoys.plant_at_start()"]
    # Its own session; a failure to open one is printed by its kind only.
    engine = _engine(tmp_path, m.BackupCredentialDecoy)

    @contextmanager
    def session():
        db = sessionmaker(bind=engine)()
        try:
            yield db
        finally:
            db.close()
    from app.core import database
    from app.core.config import settings
    monkeypatch.setattr(database, "get_db_context", session)
    monkeypatch.setattr(settings, "encryption_key", SECRET)
    monkeypatch.setenv(D.ENV_NAME, "set by setup")
    loaded = D.plant_at_start()
    assert loaded is not None and loaded.status["database-row"] == D.PLANTED
    assert "[OK] Decoys: env-variable not read, database-row planted, storage-file" in capsys.readouterr().out

    def broken():
        raise RuntimeError("no database " + FROZEN["database-row"])
    monkeypatch.setattr(database, "get_db_context", broken)
    assert D.plant_at_start() is None
    said = capsys.readouterr().out
    assert "The decoys were not checked at the start (RuntimeError)" in said and FROZEN["database-row"] not in said


# ---- the file: never through a link, never seen by the cleanup -----------------------------------------------------

def test_a_folder_in_the_files_place_is_left_alone(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ENCRYPTION_KEY", SECRET)
    (tmp_path / D.FILE_NAME).mkdir()
    (tmp_path / D.FILE_NAME / "inside").write_bytes(b"kept")
    EP._plant_decoy_file(str(tmp_path))
    assert (tmp_path / D.FILE_NAME / "inside").read_bytes() == b"kept"
    assert D.file_status(tmp_path) == D.ABSENT
    err = capsys.readouterr().err
    assert "name is taken by something else" in err and FROZEN["storage-file"] not in err


def test_a_link_in_the_files_place_is_never_written_through(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ENCRYPTION_KEY", SECRET)
    outside = tmp_path / "outside"
    outside.write_bytes(FROZEN_FILE)                       # even with the decoy's own bytes behind it
    (tmp_path / "volume").mkdir()
    link = tmp_path / "volume" / D.FILE_NAME
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip("cannot make a link here: %s" % type(exc).__name__)
    EP._plant_decoy_file(str(tmp_path / "volume"))
    assert os.path.islink(link) and outside.read_bytes() == FROZEN_FILE
    assert D.file_status(tmp_path / "volume") == D.ABSENT
    assert FROZEN["storage-file"] not in capsys.readouterr().err


def test_a_pipe_put_in_the_files_place_after_it_was_looked_at_never_holds_the_start(tmp_path, monkeypatch, capsys):
    """Between the look at the name and its opening, a regular file can be swapped for a pipe: the open does not wait
    for a writer (the start would hang), and what was opened is read only when it is the file looked at."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("no named pipes here")
    import threading
    monkeypatch.setenv("ENCRYPTION_KEY", SECRET)
    path = tmp_path / D.FILE_NAME
    os.mkfifo(path)
    real_lstat = os.lstat
    size = len(FROZEN_FILE)

    def as_it_was(name, *args, **kwargs):
        # What the look found before the swap: a regular file of the decoy's size.
        if str(name) == str(path):
            looked = real_lstat(name)
            return os.stat_result((stat.S_IFREG | 0o600, looked.st_ino, looked.st_dev, 1, 0, 0, size, 0, 0, 0))
        return real_lstat(name, *args, **kwargs)

    monkeypatch.setattr(EP.os, "lstat", as_it_was)
    done = threading.Event()
    worker = threading.Thread(target=lambda: (EP._plant_decoy_file(str(tmp_path)), done.set()), daemon=True)
    worker.start()
    try:
        assert done.wait(10), "the start waited on a pipe"
    finally:
        if not done.is_set():
            # Let the stuck open go, so no thread is left behind.
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
            os.close(fd)
            worker.join(10)
    monkeypatch.setattr(EP.os, "lstat", real_lstat)
    assert stat.S_ISFIFO(os.lstat(path).st_mode)                # left as it is
    err = capsys.readouterr().err
    assert "name is taken by something else" in err and FROZEN["storage-file"] not in err


def test_a_write_that_fails_leaves_no_temporary_file_and_no_value_in_the_error_output(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ENCRYPTION_KEY", SECRET)

    def refused(_src, _dst):
        raise PermissionError("refused " + FROZEN["storage-file"])
    monkeypatch.setattr(EP.os, "replace", refused)
    EP._plant_decoy_file(str(tmp_path))
    assert list(tmp_path.iterdir()) == []
    err = capsys.readouterr().err
    assert "the decoy file was not written (PermissionError)" in err and FROZEN["storage-file"] not in err


class _NoSessions:
    """A database with no upload session in it."""

    def query(self, *_a, **_k):
        return self

    def filter(self, *_a, **_k):
        return self

    def all(self):
        return []

    def rollback(self):
        """What was read ends."""

    def commit(self):
        raise AssertionError("nothing to commit")


def test_the_cleanup_of_upload_pieces_never_sees_the_file(tmp_path, monkeypatch):
    """The decoy sits at the top of the storage volume; the inspection and the sweep of upload pieces read only the
    _uploads folder beside it: they count, measure and remove exactly the pieces, and never touch the decoy."""
    from app.api import api_server
    from app.core import chunk_cleanup
    monkeypatch.setattr(api_server.settings, "file_storage_path", str(tmp_path))
    monkeypatch.setenv("ENCRYPTION_KEY", SECRET)
    EP._plant_decoy_file(str(tmp_path))
    decoy = tmp_path / D.FILE_NAME
    assert decoy.parent == Path(api_server.settings.file_storage_path)
    assert api_server._uploads_root() == tmp_path / "_uploads"
    piece = tmp_path / "_uploads" / "0f1e2d3c-0000-4000-8000-000000000001"
    piece.mkdir(parents=True)
    (piece / "chunk_0").write_bytes(b"x" * 1234)
    old = time.time() - 3600
    os.utime(piece, (old, old))
    touched = []
    real_size, real_rmtree = api_server._dir_size_bytes, api_server.shutil.rmtree
    monkeypatch.setattr(api_server, "_dir_size_bytes", lambda p: touched.append(Path(p)) or real_size(p))
    monkeypatch.setattr(api_server.shutil, "rmtree", lambda p, **k: touched.append(Path(p)) or real_rmtree(p, **k))

    seen = run_coroutine(api_server.inspect_upload_sessions(current_user=None, db=_NoSessions()))
    assert (seen["chunk_dirs"], seen["orphan_dirs"], seen["bytes_on_disk"]) == (1, 1, 1234), seen
    swept = run_coroutine(api_server._sweep_orphaned_upload_chunks(_NoSessions()))
    assert (swept["scanned_dirs"], swept["dirs_removed"], swept["bytes_reclaimed"]) == (1, 1, 1234), swept
    assert not piece.exists() and (tmp_path / "_uploads").is_dir()
    assert touched and all(p.parent == tmp_path / "_uploads" for p in touched), touched
    # A session that fails to finish clears its own folder and nothing beside it.
    other = tmp_path / "_uploads" / "0f1e2d3c-0000-4000-8000-000000000002"
    other.mkdir()

    class _Row:
        filename = mime_type = error_message = None

        def __init__(self, status):
            self.status = status

    class _Db:
        """The row is read again under its lock first, and one another finish ended meanwhile keeps its state."""
        ended = []

        def refresh(self, row, with_for_update=False):
            assert with_for_update

        def commit(self):
            self.ended.append("commit")

        def rollback(self):
            self.ended.append("rollback")
    row, done = _Row("active"), _Row("complete")
    chunk_cleanup.fail_chunk_session(_Db(), row, other, "failed")
    assert row.status == "failed" and not other.exists() and _Db.ended == ["commit"]
    other.mkdir()
    chunk_cleanup.fail_chunk_session(_Db(), done, other, "failed")
    assert done.status == "complete" and other.exists() and _Db.ended == ["commit", "rollback"]   # its ender removes it
    assert decoy.read_bytes() == FROZEN_FILE and D.file_status(tmp_path) == D.IN_PLACE


# ---- .env: update, the vault, restore ------------------------------------------------------------------------------

def test_update_never_copies_the_variable_and_the_example_gives_it_no_value():
    assert DV.never_copied_from_example(D.ENV_NAME)
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert ("# %s=\n" % D.ENV_NAME) in example
    assert [k for k, _line in DV.missing_example_lines(example, "") if k == D.ENV_NAME] == []
    after, added = DV.add_missing_example_lines(b"COMPOSE_PROFILES=combined\n", example, "2026-12-11")
    assert D.ENV_NAME.encode("ascii") not in after and D.ENV_NAME not in [k for k, _line in added]


def test_the_vault_reads_the_variable_nowhere():
    """Only the module that names the decoys names it, as a name to describe and to look for in the environment (is
    it there: never its value); no settings field holds it."""
    from app.core.config import Settings
    assert "backup_encryption_key_old" not in Settings.model_fields
    assert Settings.model_config.get("extra") == "ignore"                 # a .env line it does not know is ignored
    naming = sorted(str(p.relative_to(ROOT)).replace("\\", "/") for p in (ROOT / "app").rglob("*.py")
                    if D.ENV_NAME in p.read_text(encoding="utf-8"))
    assert naming == ["app/core/tripwire_decoys.py"], naming
    source = (ROOT / "app" / "core" / "tripwire_decoys.py").read_text(encoding="utf-8")
    assert source.count("os.environ") == 1 and "ENV_NAME in os.environ" in source and "getenv(" not in source


def test_a_restore_installs_the_backups_line_byte_for_byte(tmp_path, monkeypatch, capsys):
    import test_dockvault_restore_keeps_env as R
    monkeypatch.setattr(R.dv, "tighten_secret_file", lambda _path: True)
    monkeypatch.setattr(R.dv, "archive_digest_in_docker", R._host_digest, raising=False)
    backup = R._env_bytes(R.HERE)
    parsed = R.dv.parse_env(backup.decode("utf-8"))
    assert parsed[D.ENV_NAME] == R.dv.decoy_value(parsed["ENCRYPTION_KEY"])
    (tmp_path / ".env").write_bytes(R._env_bytes(R.HERE))
    bundle = R._bundle(tmp_path, backup)
    R._restore(R._tool(tmp_path, monkeypatch, []), bundle)
    assert (tmp_path / ".env").read_bytes() == backup
    out = capsys.readouterr()
    assert parsed[D.ENV_NAME] not in out.out + out.err


# ---- an earlier release, and no value in any output ---------------------------------------------------------------

def test_putting_the_decoys_in_place_records_no_data_requirement(tmp_path):
    """No row in data_requirements (whose default is PostgreSQL's, so it is made here by hand), which is what would
    stop an earlier release on this data. tests/test_tripwire_decoys_pg.py checks it on the real table too."""
    engine = _engine(tmp_path, m.BackupCredentialDecoy)
    with engine.begin() as c:
        c.execute(text('CREATE TABLE data_requirements ("key" VARCHAR(64) PRIMARY KEY, requires_at_least VARCHAR(32), '
                       'reason TEXT, undo TEXT, since DATETIME)'))
    db = sessionmaker(bind=engine)()
    D.load(db, storage_root=tmp_path, secret=SECRET)
    assert db.execute(text("SELECT count(*) FROM data_requirements")).scalar() == 0
    db.close()
    source = (ROOT / "app" / "core" / "tripwire_decoys.py").read_text(encoding="utf-8")
    assert "data_requirement" not in source and "rollback_marker" not in source


def test_no_value_reaches_the_output_the_error_output_or_a_log(tmp_path, monkeypatch, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv("ENCRYPTION_KEY", SECRET)
    engine = _engine(tmp_path, m.BackupCredentialDecoy)
    db = sessionmaker(bind=engine)()
    loaded = D.load(db, storage_root=tmp_path, secret=SECRET)
    print(D.describe(loaded), repr(loaded), repr(D.matcher(SECRET)))
    EP._plant_decoy_file(str(tmp_path))
    EP._plant_decoy_file(str(tmp_path))
    db.close()
    out = capsys.readouterr()
    said = (out.out + out.err + caplog.text).encode("utf-8")
    assert said.strip()
    for value in set(_all_needles()):
        assert value not in said, value
    assert D.matcher(SECRET).scan(said) is None
