"""Whether a folder has a file or a folder of a name is answered from the index of the names, however much is in the
folder, on a real PostgreSQL in a throwaway container (docker): app/services/vault_service.py name_is.

It is asked before every upload, at every rename and for every path over SFTP. Asked as "the sealed name's index, or the
name in the clear", no index could answer, and every row of the folder was read. The plans are read here, never a time:
how many rows each statement took up. Rows from before names were sealed are still found by the name in the clear. That
the right one of two is found is held offline (tests/test_a_name_kept_from_before.py, tests/test_item_names.py).
"""
import re
import uuid
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import event, or_, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chat_references_pg import server, world  # noqa: E402,F401
from test_host_accounts import _person  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import security  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.services import vault_service as vs  # noqa: E402
from app.sftp.sftp_server import SFTPServerInterface as Sftp  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

FULL = 3000


@pytest.fixture
def full(world):  # noqa: F811
    """A folder with FULL files and FULL folders, sealed as they are kept, and one of each from before that."""
    w = world
    w.ada = _person(w, "ada", email="ada@example.com")
    with w.factory() as db:
        vault = m.Vault(name="full", owner_id=w.ada, type="standard")
        db.add(vault)
        db.flush()
        top = m.Folder(vault_id=vault.id, name="full", created_by=w.ada)
        db.add(top)
        db.flush()
        for model, kind, inside in ((m.File, True, "folder_id"), (m.Folder, False, "parent_folder_id")):
            rows = []
            for n in range(FULL + 1):
                name = f"{model.__name__} {n}"
                own = (dict(original_name=name, size_bytes=1, storage_path=f"p{n}", uploaded_by=w.ada) if kind
                       else dict(name=name, created_by=w.ada))
                rows.append(model(id=uuid.uuid4(), vault_id=vault.id, **{inside: top.id}, **own))
            for row in rows[:FULL]:
                vs._seal_named_object(vault, row, is_file=kind)
            db.add_all(rows)
        w.vault, w.top = vault.id, top.id
        db.commit()
    with w.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.execute(text("VACUUM ANALYZE"))
    return w


def _taken_up(step) -> int:
    """How many rows of files and folders a plan read, those it threw away among them."""
    here = 0
    if step.get("Relation Name") in ("files", "folders"):
        here = step["Actual Loops"] * (step["Actual Rows"] + step.get("Rows Removed by Filter", 0)
                                       + step.get("Rows Removed by Index Recheck", 0))
    return here + sum(_taken_up(one) for one in step.get("Plans", ()))


def _read_for(w, what) -> tuple:
    """What ``what(db)`` answers, and the most rows one of its statements about names took up."""
    asked = []
    with w.factory() as db:
        def note(_conn, _cursor, sql, args, *_):
            if sql.startswith("SELECT") and "name_bi =" in sql:
                asked.append((sql, args))
        event.listen(w.engine, "before_cursor_execute", note)
        try:
            answer = what(db)
        finally:
            event.remove(w.engine, "before_cursor_execute", note)
        assert asked
        return answer, max(_taken_up(db.connection().exec_driver_sql("EXPLAIN (ANALYZE, FORMAT JSON) " + sql, args)
                                     .scalar()[0]["Plan"]) for sql, args in asked)


def _file(w, name):
    return lambda db: Sftp._resolve_file(None, db, w.vault, w.top, name)


def _folder_called(w, name):
    return lambda db: db.query(m.Folder).filter(m.Folder.vault_id == w.vault, m.Folder.parent_folder_id == w.top,
                                                vs.name_is(m.Folder, w.vault, name)).first()


def _kept(w, name):
    return lambda db: vs.name_as_kept(db, w.vault, w.top, name)


def _refused(w, name):
    """The check before an upload, for somebody who may not replace files."""
    def ask(db):
        try:
            api._reject_unreplaceable_upload(db, w.vault, w.top, name, None)
        except api.HTTPException as refused:
            return refused.status_code
    return ask


@pytest.mark.parametrize("name, there", [("File 7", True), (f"File {FULL}", True), ("nothing has it", False)])
def test_a_file_is_looked_up_without_the_folder_being_read(full, monkeypatch, name, there):
    monkeypatch.setattr(api, "_principal_can_replace_file", lambda *a: False)
    found, read = _read_for(full, _file(full, name))
    assert (found is not None) == there and read <= 5, read
    status, read = _read_for(full, _refused(full, name))
    assert status == (409 if there else None) and read <= 5, read


@pytest.mark.parametrize("name, there", [("Folder 7", True), (f"Folder {FULL}", True), ("nothing has it", False)])
def test_a_folder_is_looked_up_without_the_others_being_read(full, name, there):
    found, read = _read_for(full, _folder_called(full, name))
    assert (found is not None) == there and read <= 5, read


def test_a_name_with_control_characters_is_looked_up_so_too(full):
    kept, read = _read_for(full, _kept(full, "no\tsuch"))
    assert kept == "nosuch" and read <= 5, read


def test_every_place_asks_through_the_one_condition():
    """A name in the clear beside the index in one "or" is what made the database read the folder."""
    for path in Path(vs.__file__).parents[1].rglob("*.py"):
        code = path.read_text(encoding="utf-8")
        assert not re.search(r"or_\(\s*\w+\.name_bi ==[^\n]*\n?\s*\w+\.(original_name|name) ==", code), path


def _held_twice(w) -> list:
    """The files and folders with a name in the clear beside their index."""
    with w.factory() as db:
        return [r[0] for r in db.execute(text(
            "SELECT id FROM files WHERE name_bi IS NOT NULL AND coalesce(original_name, name) IS NOT NULL UNION ALL "
            "SELECT id FROM folders WHERE name_bi IS NOT NULL AND name IS NOT NULL"))]


def _as_asked_before(w, name) -> tuple:
    """Whether a file and a folder of ``name`` are found, by name_is and by the plain "or" it stands for."""
    index = security.name_blind_index(w.vault, name)
    with w.factory() as db:
        return tuple((db.query(model.id).filter(model.vault_id == w.vault, vs.name_is(model, w.vault, name)).all(),
                      db.query(model.id).filter(model.vault_id == w.vault, or_(model.name_bi == index, clear == name))
                      .all()) for model, clear in ((m.File, m.File.original_name), (m.Folder, m.Folder.name)))


def test_every_way_a_name_is_written_leaves_it_in_one_place(full, monkeypatch):
    """Made, renamed, renamed from before names were sealed, sealed at the start, and renamed under another key: no row
    has an index and another name in the clear, so nothing the plain "or" found is lost. Mutation: a rename that leaves
    the new name in the clear beside the index: caught."""
    w, names = full, ["File 7", f"File {FULL}", "Folder 7", f"Folder {FULL}", "File new", "Folder new", "Folder made"]

    def one(model, name):
        with w.factory() as db:
            return db.query(model.id).filter(model.vault_id == w.vault, vs.name_is(model, w.vault, name)).scalar()

    def rename(what, name):
        with w.factory() as db:
            service = vs.VaultService(db, PermissionService(db))
            service.rename_file(what, name, db.get(m.User, w.ada), vault_id=w.vault)

    def right(*there):
        assert _held_twice(w) == []
        for name in names:
            for now, before in _as_asked_before(w, name):
                assert now == before and len(now) <= 1, name
        assert [name for name in names if any(now for now, _ in _as_asked_before(w, name))] == list(there)

    right("File 7", f"File {FULL}", "Folder 7", f"Folder {FULL}")
    old_file, old_folder = one(m.File, f"File {FULL}"), one(m.Folder, f"Folder {FULL}")
    with w.factory() as db:
        vs.VaultService(db, PermissionService(db)).create_folder(w.vault, "Folder made", db.get(m.User, w.ada),
                                                                 parent_folder_id=w.top)
    rename(one(m.File, "File 7"), "File new")
    rename(old_folder, "Folder new")                                    # from before names were sealed
    right(f"File {FULL}", "Folder 7", "File new", "Folder new", "Folder made")
    api._backfill_encrypted_names()
    with w.factory() as db:
        assert db.query(m.File).filter(m.File.name_bi.is_(None)).count() == 0
    right(f"File {FULL}", "Folder 7", "File new", "Folder new", "Folder made")
    # Another key: a sealed name can neither be read nor looked up, by either question. A rename puts it right.
    monkeypatch.setattr(security.settings, "encryption_key", Fernet.generate_key().decode())
    right()
    rename(old_file, "File new")
    rename(old_folder, "Folder new")
    right("File new", "Folder new")


def test_a_sealed_row_has_no_name_in_the_clear(full):
    """What the condition rests on: a row that has an index is found by it alone."""
    with full.factory() as db:
        for table, clear in (("files", "coalesce(original_name, name)"), ("folders", "name")):
            assert db.execute(text(f"SELECT count(*) FILTER (WHERE {clear} IS NOT NULL), count(*) FROM {table} "
                                   "WHERE name_bi IS NOT NULL")).one() == (0, FULL)
