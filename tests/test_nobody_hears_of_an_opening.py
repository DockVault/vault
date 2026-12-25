"""When a vault was last opened is recorded for nobody; each person has only their own "last viewed".

A vault's members used to read it in the list of vaults, twice: as ``last_accessed``, and as ``updated_at``, which moved
with every opening. Nothing showed or used either, and an opening made the list of every other member count as changed.
"""
import os
import subprocess
import uuid
from datetime import datetime
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from conftest import ApiClient, skip_if_container_absent

DB = os.environ.get("VAULT_DB_CONTAINER", "vault-db")
THEN = datetime(2026, 1, 2, 3, 4, 5)


@pytest.fixture
def vaults(tmp_path):
    """Sessions on a database with the vaults' table alone, and what is written there."""
    from app.core import models as m
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'vaults.db'}")
    m.Vault.__table__.create(engine)
    writes = []
    make = sessionmaker(bind=engine, autocommit=False, autoflush=False)

    @sa.event.listens_for(engine, "before_cursor_execute")
    def _note(conn, cursor, statement, *rest):
        if not statement.lstrip().startswith("SELECT"):
            writes.append(statement)

    yield SimpleNamespace(make=make, writes=writes, m=m)
    engine.dispose()


def _add(vaults, count, **more):
    owner = uuid.uuid4()
    with vaults.make() as db:
        db.add_all(vaults.m.Vault(id=uuid.uuid4(), owner_id=owner, type="standard", updated_at=THEN, **more)
                   for _ in range(count))
        db.commit()
    return owner


@pytest.mark.unit
def test_the_answer_about_a_vault_has_no_place_for_it():
    from app.api.api_server import VaultResponse
    assert "last_accessed" not in VaultResponse.model_fields
    assert "last_viewed_at" in VaultResponse.model_fields, "when the person themselves opened it"


@pytest.mark.unit
def test_opening_a_vault_writes_nothing_and_ends_its_transaction(vaults):
    from app.services.vault_service import VaultService
    owner = _add(vaults, 1)
    del vaults.writes[:]
    svc = VaultService.__new__(VaultService)
    svc.db = vaults.make()
    svc.permission_service = SimpleNamespace(require_vault_permission=lambda *a, **k: None)
    vault_id = svc.db.query(vaults.m.Vault.id).scalar()
    vault = svc.get_vault(vault_id, SimpleNamespace(id=owner, role=None))
    assert not svc.db.in_transaction(), "get_vault no longer ends its transaction"
    assert vaults.writes == [] and vault.id == vault_id
    assert (vault.last_accessed, vault.updated_at) == (None, THEN)
    svc.db.close()


@pytest.mark.unit
def test_a_start_forgets_the_times_already_stored_and_changes_nothing_else(vaults, monkeypatch):
    from app.core import last_opened_migration as migration
    monkeypatch.setattr(migration, "_BATCH", 3)
    _add(vaults, 7, last_accessed=THEN)
    _add(vaults, 2)
    del vaults.writes[:]
    with vaults.make() as db:
        assert migration.forget_last_openings(db) == 7
        assert len(vaults.writes) == 3, "in batches"
        assert set(db.query(vaults.m.Vault.last_accessed, vaults.m.Vault.updated_at)) == {(None, THEN)}
        assert migration.forget_last_openings(db) == 0 and len(vaults.writes) == 3, "nothing to do at the next start"


def _psql(sql):
    out = subprocess.run(["docker", "exec", DB, "psql", "-U", "sftp_user", "-d", "sftp_db", "-v", "ON_ERROR_STOP=1",
                          "-Atc", sql], capture_output=True, text=True, timeout=60)
    skip_if_container_absent(out, DB)
    assert out.returncode == 0, out.stderr[:300]
    return out.stdout.strip()


@pytest.mark.integration
def test_a_members_list_of_vaults_is_the_same_after_somebody_else_opened_one(admin, temp_vault):
    vid, person = temp_vault["id"], admin.create_user()
    member = ApiClient()
    try:
        member.login(person["_username"], person["_password"])
        given = admin.post(f"/vaults/{vid}/permissions", json={"user_id": person["id"], "level": "write"})
        assert given.status_code in (200, 201), given.text
        _psql(f"UPDATE vaults SET updated_at = now() - interval '1 day' WHERE id = '{vid}'")
        before = member.get("/vaults")
        assert vid in [v["id"] for v in before.json()] and before.headers["ETag"]
        assert "last_accessed" not in before.text
        assert admin.get(f"/vaults/{vid}").status_code == 200
        assert admin.get(f"/vaults/{vid}/files").status_code == 200
        again = member.get("/vaults", headers={"If-None-Match": before.headers["ETag"]})
        assert again.status_code == 304, (before.json(), again.json())
        assert _psql(f"SELECT last_accessed IS NULL FROM vaults WHERE id = '{vid}'") == "t"
        # What does change the vault still counts.
        sent = admin.post(f"/vaults/{vid}/files", files=[("files", ("new.txt", b"x", "text/plain"))])
        assert sent.status_code == 200, sent.text
        assert member.get("/vaults", headers={"If-None-Match": before.headers["ETag"]}).status_code == 200
    finally:
        admin.delete_user(person["id"])
