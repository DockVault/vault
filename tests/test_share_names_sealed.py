"""A share list names a standard vault's vault, folder and file, though those names are sealed at rest.

A standard vault stores these names sealed (enc_name, with the plain column NULL), and the ORM's load event
opens them when a whole row is loaded. The share lists read every name of a page at once
(_share_target_names). Written after that read asked for the name columns alone: it got NULL, and every share
showed no name. The tables here are real models in SQLite, with the names sealed as the server seals them, so
the load event runs exactly as it does on a deployment.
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
