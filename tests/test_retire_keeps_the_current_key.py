"""Retiring older key versions of a zero-knowledge vault never deletes the current one.

The floor below which retire-version deletes members' key rows is the lowest epoch still in use, read from
metadata the browser declared: a file's key_version, a sealed name's name_key_version. A value above the
vault's current epoch would put the floor above it, and the retire would delete every member's current key row:
the vault key itself, for everyone. The floor is capped at the current epoch, so such a value deletes only what
lies below the current epoch. Run offline on the route itself, against the kept-tables test database.
"""
import inspect
import uuid
from datetime import datetime

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import ecc_router as E  # noqa: E402
from app.core import hold_refusals as hr  # noqa: E402
from app.core import models as m  # noqa: E402
from _async_run import run_coroutine  # noqa: E402

pytestmark = pytest.mark.unit

NOW = datetime(2026, 11, 27, 10, 0)
RETIRE = inspect.unwrap(E.retire_dek_versions)


@pytest.fixture(autouse=True)
def text_ids(monkeypatch):
    """The route takes the vault's id as text; SQLite's id type is taught to read it as Postgres does."""
    from sqlalchemy.sql import sqltypes
    original = sqltypes.Uuid.bind_processor

    def bind_processor(self, dialect):
        inner = original(self, dialect)
        if inner is None:
            return None
        return lambda value: inner(uuid.UUID(value) if isinstance(value, str) else value)
    monkeypatch.setattr(sqltypes.Uuid, "bind_processor", bind_processor)


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    monkeypatch.setattr(hr, "_now", lambda: NOW)
    monkeypatch.setattr(E, "_ecc_rate_limit", lambda user, bucket: None)


@pytest.fixture
def db(text_ids):
    from _kept_db import kept_database
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


@pytest.fixture
def olga(db):
    u = m.User(username="olga", email="olga@example.test", password_hash="x", role=m.RoleEnum.USER,
               is_active=True, is_locked=False)
    db.add(u)
    db.commit()
    return u


def _vault(db, owner, *, name_epoch=None):
    """A zero-knowledge vault at epoch 2, with the owner's key rows for epochs 1 and 2."""
    v = m.Vault(id=uuid.uuid4(), owner_id=owner.id, type="zero_knowledge", key_wrapping_mode="direct",
                dek_version=2, enc_name="zk2:sealed" if name_epoch else None, name_key_version=name_epoch)
    db.add(v)
    for epoch in (1, 2):
        db.add(m.VaultMemberKey(vault_id=v.id, user_id=owner.id, encrypted_dek=f"w{epoch}",
                                ephemeral_public_key="e", key_version=epoch))
    db.commit()
    return v


def _epochs(db, vault):
    return sorted(k.key_version for k in db.query(m.VaultMemberKey).filter(m.VaultMemberKey.vault_id == vault.id))


def _retire(db, vault, user):
    return run_coroutine(RETIRE(vault_id=str(vault.id), current_user=user, db=db))


def test_a_name_sealed_under_a_later_epoch_does_not_retire_the_current_key(db, olga):
    v = _vault(db, olga, name_epoch=9)
    assert E._lowest_epoch_in_use(db, v.id, v) == 9, "the declared epoch is what the scan reads"
    out = _retire(db, v, olga)
    assert _epochs(db, v) == [2], "the current epoch's key row stays; only epoch 1 goes"
    assert out["retired_below_version"] == 2 and out["rows_deleted"] == 1


def test_a_file_declaring_a_later_epoch_does_not_retire_the_current_key(db, olga):
    v = _vault(db, olga)
    db.add(m.File(id=uuid.uuid4(), vault_id=v.id, name=None, storage_path=f"{v.id}/f", size_bytes=1,
                  encryption_metadata={"key_version": 7}))
    db.commit()
    out = _retire(db, v, olga)
    assert _epochs(db, v) == [2] and out["retired_below_version"] == 2


def test_the_cap_changes_nothing_when_the_epochs_in_use_are_at_or_below_the_current_one(db, olga):
    """The control: a file at epoch 1 keeps both rows, a vault whose only file is at epoch 2 loses epoch 1."""
    v = _vault(db, olga)
    f = m.File(id=uuid.uuid4(), vault_id=v.id, name=None, storage_path=f"{v.id}/f", size_bytes=1,
               encryption_metadata={"key_version": 1})
    db.add(f)
    db.commit()
    assert _retire(db, v, olga)["rows_deleted"] == 0 and _epochs(db, v) == [1, 2]
    f.encryption_metadata = {"key_version": 2}
    db.commit()
    assert _retire(db, v, olga)["rows_deleted"] == 1 and _epochs(db, v) == [2]


def test_a_create_refuses_a_name_sealed_under_a_later_epoch_than_a_new_vaults():
    """A new vault is at epoch 1, so a create's name sealed under a later one is refused (400) before anything is
    stored. tests/test_zk_create_requires_sealed_name.py runs it against a deployment; this pins it in every lane."""
    from pathlib import Path
    source = (Path(E.__file__).parent / "api_server.py").read_text(encoding="utf-8")
    at = source.index("            if _name_key_version > 1:\n")
    assert "Vault name epoch is ahead of the vault's current key epoch." in source[at:at + 300]
    assert source.index("if _name_key_version < 1 or _name_key_version > 2147483647:") < at
