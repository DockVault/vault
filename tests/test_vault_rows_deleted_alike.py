"""A vault's rows deleted in a few statements leave the database as the ORM's cascades leave it, row for row: offline,
on SQLite with its foreign keys enforced (tests/test_host_accounts.py's database, with every table).

The vault holds a row in every table that names it, or names a row that does (tests/_vault_rows.py); another vault,
of another person, holds the same and stays. The database is copied; on one copy the ORM's cascades delete the vault's
rows (the Vault object deleted from a session), on the other the deletion under test does. Every table of the two
copies must then hold the same rows, and the deletion must have reached every one of those tables and left the
other vault's rows. The deletions under test: VaultService.delete_vaults_rows_at_once (the host's deletion of a
person, three statements and the database's cascades), and VaultService.delete_vault_rows (what the deletion of a
vault, POST /vaults/{id}/delete, runs for the rows). tests/test_vault_rows_deleted_alike_pg.py does the same on
PostgreSQL, with its triggers.

Both deletions run in the caller's session, beside what it holds: what it holds unsent goes before their statements.
"""
import shutil

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _vault_rows as vr  # noqa: E402
from test_host_accounts import _person, world  # noqa: E402,F401 -- the database, with every table
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit


def _copy(world, tmp_path):
    """A second engine over a copy of ``world``'s database file, its foreign keys enforced as the original's are."""
    world.engine.dispose()
    path = tmp_path / "copy.db"
    shutil.copy(tmp_path / "host.db", path)
    engine = sa.create_engine(f"sqlite:///{path}")
    sa.event.listen(engine, "connect", lambda connection, _record: connection.execute("PRAGMA foreign_keys=ON"))
    return engine


@pytest.mark.parametrize("deletion", sorted(vr.DELETIONS))
def test_a_vaults_rows_deleted_are_the_rows_the_orms_cascades_delete_row_for_row(world, tmp_path, deletion):
    owner, other = _person(world, "olga"), _person(world, "otto")
    made = {}
    goes = vr.seed(world, owner, "goes", made)
    vr.seed(world, other, "stays", made)
    before = vr.every_row(world.engine)
    naming = vr.naming_tables(world.md)
    assert {"vault_members", "public_links", "shares", "share_claims", "receiver_upload_sessions"} <= set(naming)
    assert [n for n in (*vr.TARGETS, *naming) if len(before[n]) < 2] == [], "a row of each vault in every table"
    copy = _copy(world, tmp_path)
    try:
        with world.factory() as db:
            vr.by_the_orms_cascades(db, goes, db.get(m.User, owner))
        with sessionmaker(bind=copy)() as db:
            vr.DELETIONS[deletion](db, goes, db.get(m.User, owner))
        by_the_orm, by_it = vr.every_row(world.engine), vr.every_row(copy)
    finally:
        copy.dispose()
    assert vr.unlike(by_the_orm, by_it) == {}
    assert vr.not_reached(world.md, before, by_the_orm) == []


def _grant(db, vault_id):
    return db.query(m.VaultStorageGrant).filter(m.VaultStorageGrant.vault_id == vault_id).first()


@pytest.mark.parametrize("pending", ["changed", "added"])
@pytest.mark.parametrize("deletion", sorted(vr.DELETIONS))
def test_what_the_session_holds_unsent_goes_before_the_rows_and_the_commit_takes_it(world, deletion, pending):
    """The caller's session may hold changes it has not sent (it does not flush by itself, as the app's does not): a
    change to a row the database's cascades delete with the vault (its storage grant), or a new row naming the
    vault. Both are sent before the deletion's statements, so the commit neither updates a row that is gone nor
    adds one naming a vault that is: the commit goes through, every row of the vault is gone, and the change the
    session held for the other vault is kept."""
    owner, other = _person(world, "olga"), _person(world, "otto")
    made = {}
    goes = vr.seed(world, owner, "goes", made)
    stays = vr.seed(world, other, "stays", made)
    with world.factory() as db:
        if pending == "changed":
            _grant(db, goes).granted_bytes = 7
        else:
            db.add(m.VaultStorageGrant(vault_id=goes, user_id=other, granted_bytes=7))
        kept = _grant(db, stays)
        kept.granted_bytes, kept_id = 9, kept.id
        assert not db.autoflush and (db.dirty or db.new)
        vr.DELETIONS[deletion](db, goes, db.get(m.User, owner))
    with world.factory() as db:
        assert db.get(m.Vault, goes) is None
        assert [db.query(model).filter(model.vault_id == goes).count()
                for model in (m.Folder, m.File, m.VaultStorageGrant)] == [0, 0, 0]
        assert db.get(m.VaultStorageGrant, kept_id).granted_bytes == 9


@pytest.mark.parametrize("deletion", sorted(vr.DELETIONS))
def test_afterwards_the_session_holds_no_vault_folder_or_file_object_of_the_deleted_vault(world, deletion):
    """The statements go past the session, so the deletion takes out of it the vault, folder and file objects of the
    vault it deleted (each would name a row that is gone); those of the other vault stay in it."""
    owner, other = _person(world, "olga"), _person(world, "otto")
    made = {}
    goes = vr.seed(world, owner, "goes", made)
    stays = vr.seed(world, other, "stays", made)
    with world.factory() as db:
        held = {vault_id: [db.get(m.Vault, vault_id), *db.query(m.Folder).filter(m.Folder.vault_id == vault_id),
                           *db.query(m.File).filter(m.File.vault_id == vault_id)] for vault_id in (goes, stays)}
        assert [[type(o).__name__ for o in held[vault_id]].count(kind) for vault_id in (goes, stays)
                for kind in ("Vault", "Folder", "File")] == [1, 2, 2] * 2
        vr.DELETIONS[deletion](db, goes, db.get(m.User, owner))
        assert [o for o in held[goes] if o in db] == []
        assert [o for o in held[stays] if o not in db] == []
