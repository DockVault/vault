"""A share list names a standard vault's vault, folder and file, though those names are sealed at rest.

A standard vault stores these names sealed (enc_name, with the plain column NULL), and the ORM's load event
opens them when a whole row is loaded. The share lists read every name of a page at once
(_share_target_names). Written after that read asked for the name columns alone: it got NULL, and every share
showed no name. The tables here are real models in SQLite, with the names sealed as the server seals them, so
the load event runs exactly as it does on a deployment.

The lists show nothing else of a vault, a folder or a file, so models.names_alone reads and opens nothing else: it has
to name every kind of row as the whole row does.
"""
import tempfile
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server  # noqa: E402
from app.core import models, security  # noqa: E402
from app.core.models import File, Folder, Vault  # noqa: E402
from app.core.security import _runtime_settings, encrypt_object_field  # noqa: E402

pytestmark = pytest.mark.unit

_runtime_settings()          # the runtime the sealing reads its key from


@pytest.fixture
def db():
    _runtime_settings()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'shares.db'}")
        with engine.begin() as conn:
            for model in (Vault, Folder, File):
                # The tables only, no indexes: some are PostgreSQL expressions SQLite cannot build.
                conn.execute(sa.schema.CreateTable(model.__table__))
        session = sessionmaker(bind=engine)()
        yield session
        session.close()
        engine.dispose()


def _sealed_vault_folder_and_file(db):
    vault_id, folder_id, file_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    db.add(Vault(id=vault_id, owner_id=uuid.uuid4(), type="standard", name=None,
                 enc_name=encrypt_object_field(vault_id, vault_id, "Quarterly reports", "name")))
    db.add(Folder(id=folder_id, vault_id=vault_id, name=None,
                  enc_name=encrypt_object_field(vault_id, folder_id, "Board minutes", "name")))
    db.add(File(id=file_id, vault_id=vault_id, size_bytes=3, storage_path=f"{vault_id}/{file_id}",
                name=None, original_name=None,
                enc_name=encrypt_object_field(vault_id, file_id, "plan.xlsx", "name")))
    db.commit()
    db.expunge_all()         # nothing cached: each name must come back through a read of the database
    return vault_id, folder_id, file_id


def test_the_names_stored_are_sealed_and_the_plain_columns_empty(db):
    vault_id, folder_id, file_id = _sealed_vault_folder_and_file(db)
    plain = db.execute(sa.text("SELECT name FROM vaults UNION ALL SELECT name FROM folders "
                               "UNION ALL SELECT original_name FROM files")).scalars().all()
    assert plain == [None, None, None]


def test_a_share_list_names_the_sealed_vault_folder_and_file(db):
    vault_id, folder_id, file_id = _sealed_vault_folder_and_file(db)
    shares = [
        SimpleNamespace(vault_id=vault_id, target_type="vault", target_folder_id=None, target_file_id=None),
        SimpleNamespace(vault_id=vault_id, target_type="folder", target_folder_id=folder_id, target_file_id=None),
        SimpleNamespace(vault_id=vault_id, target_type="file", target_folder_id=None, target_file_id=file_id),
    ]
    names = api_server._share_target_names(db, shares)
    assert names == {
        "vault": {vault_id: "Quarterly reports"},
        "folder": {folder_id: "Board minutes"},
        "file": {file_id: "plan.xlsx"},
    }


def _every_kind_of_row(db):
    """Rows of each table whose names are kept in each of the ways there are."""
    vault, now = uuid.uuid4(), {}

    def sealed(row, name, field="name"):
        return encrypt_object_field(row if field == "vault" else vault, row, name, "name")
    for kind, plain, enc in (
            ("sealed", None, lambda row, field: sealed(row, "Ω plan", field)),
            ("sealed, and a plain name left over", "old", lambda row, field: sealed(row, "new", field)),
            ("not sealed yet", "old", lambda row, field: None),
            ("without a name", None, lambda row, field: None),
            ("an empty one", "old", lambda row, field: ""),
            ("sealed in the browser", None, lambda row, field: "zk2:" + "A" * 40),
            ("sealed in the browser, with a label", "label", lambda row, field: "zk1:" + "A" * 40),
            ("of another row", None, lambda row, field: sealed(uuid.uuid4(), "not mine", field)),
            ("no sealed name at all", "kept", lambda row, field: "broken")):
        for table in (Vault, Folder, File):
            one = uuid.uuid4()
            enc_name = enc(one, "vault" if table is Vault else "name")
            if table is Vault:
                db.add(Vault(id=one, owner_id=uuid.uuid4(), type="standard", name=plain, enc_name=enc_name))
            elif table is Folder:
                db.add(Folder(id=one, vault_id=vault, name=plain, enc_name=enc_name))
            else:
                db.add(File(id=one, vault_id=vault, size_bytes=3, storage_path=str(one), name=plain,
                            original_name=plain, enc_name=enc_name))
            now[one] = table, kind
    for kind, enc_mime in (("its type alone sealed", None), ("its type sealed in the browser", "zk2:" + "A" * 40)):
        one = uuid.uuid4()
        db.add(File(id=one, vault_id=vault, size_bytes=3, storage_path=str(one), name=None, original_name=None,
                    enc_name=sealed(one, "plan") if enc_mime else None,
                    enc_mime=enc_mime or encrypt_object_field(vault, one, "text/plain", "mime")))
        now[one] = File, kind
    db.commit()
    db.expunge_all()
    return now


def test_the_names_alone_are_those_of_the_whole_rows(db, capsys):
    kinds, seen = _every_kind_of_row(db), {}
    for table in (Vault, Folder, File):
        whole = {row.id: row.original_name if table is File else row.name for row in db.query(table)}
        said_of_the_rows = sorted(capsys.readouterr().out.splitlines())
        assert models.names_alone(db, table, table.id.in_(list(whole))) == whole
        assert sorted(capsys.readouterr().out.splitlines()) == said_of_the_rows and len(said_of_the_rows) == 2
        seen.update({kinds[one]: name for one, name in whole.items()})
    for table in (Vault, Folder, File):
        assert [seen[table, kind] for kind in (
            "sealed", "sealed, and a plain name left over", "not sealed yet", "without a name", "of another row",
            "no sealed name at all")] == ["Ω plan", "new", "old", None, None, "kept"], table
    assert seen[File, "its type sealed in the browser"] is None


def test_a_share_list_opens_the_names_alone_and_derives_what_they_have_in_common_once(db, monkeypatch):
    """(mutations: whole rows loaded -> the checksums are read; the key all come from derived for each name)"""
    vault, files = uuid.uuid4(), [uuid.uuid4() for _ in range(5)]
    db.add(Vault(id=vault, owner_id=uuid.uuid4(), type="standard", name=None,
                 enc_name=encrypt_object_field(vault, vault, "Plans", "name"),
                 enc_description=encrypt_object_field(vault, vault, "of 2027", "description")))
    for n, one in enumerate(files):
        db.add(File(id=one, vault_id=vault, size_bytes=3, storage_path=str(one), name=None, original_name=None,
                    **{f"enc_{field}": encrypt_object_field(vault, one, text, field) for field, text in (
                        ("name", f"f{n}"), ("mime", "text/plain"), ("checksum", "ab" * 32))}))
    db.commit()
    db.expunge_all()
    derived, asked = [], []
    for name in ("_name_encryption_root", "_name_object_key"):
        monkeypatch.setattr(security, name, lambda *args, real=getattr(security, name), name=name:
                            derived.append(name) or real(*args))
    sa.event.listen(db.get_bind(), "before_cursor_execute", lambda *args: asked.append(args[2]))
    shares = [SimpleNamespace(vault_id=vault, target_type="file", target_folder_id=None, target_file_id=one)
              for one in files]
    assert api_server._share_target_names(db, shares) == {
        "vault": {vault: "Plans"}, "folder": {}, "file": {one: f"f{n}" for n, one in enumerate(files)}}
    assert derived.count("_name_object_key") == 1 + len(files) and derived.count("_name_encryption_root") == 2
    assert len(asked) == 2 and not [text for text in asked if "checksum" in text or "description" in text], asked
