"""A vault with a row in every table that names it, the two ways its rows are deleted, and every table of a database
read back whole: what tests/test_vault_rows_deleted_alike.py (SQLite) and tests/test_vault_rows_deleted_alike_pg.py
(PostgreSQL) compare. Holds no tests.

The two ways:

- the ORM's cascades: the Vault object deleted from a session. The ORM deletes its folders, its files and its
  members itself, a row at a time, and leaves every other table that names the vault to the database's cascades.
- VaultService.delete_vaults_rows_at_once: the vault's files, its folders and the vault in three statements, every
  other table by the database's cascades.

The seeding is test_host_accounts.py's (a row of a table with every value it needs); a database is read back with
SELECT * over every table it has, so a table no model names (data_requirements, the kept tables) is read too.
"""
import json
import uuid

import sqlalchemy as sa

from test_host_accounts import _a_row, _insert, _vault

TARGETS = ("vaults", "folders", "files")

# A column the database fills at the deletion itself, read as whether it holds a value: the retired-id triggers
# (PostgreSQL) write each deleted id with the time of its statement.
AT_THE_DELETION = {"retired_object_ids": ("spent_at",)}


def naming_tables(md) -> list:
    """Every table, other than TARGETS, with a foreign key to one of TARGETS or to a table that has one (followed
    to the end), in the metadata's order: every table a vault's deletion reaches."""
    reached = set(TARGETS)
    grown = True
    while grown:
        grown = False
        for table in md.sorted_tables:
            if table.name not in reached and any(fk.column.table.name in reached for fk in table.foreign_keys):
                reached.add(table.name)
                grown = True
    return [t.name for t in md.sorted_tables if t.name in reached and t.name not in TARGETS]


def seed(w, owner, label, made) -> uuid.UUID:
    """A vault of ``owner`` with a folder inside another, a file in each, and a row in every naming table, each naming
    this vault's own rows (a row of a naming table names the row of this vault made before it). ``made``: the rows of
    other tables the rows need (an account, a device, a tag), shared between the vaults. Returns the vault's id."""
    vault = _vault(w, owner, label)
    top = _insert(w, "folders", vault_id=vault, name=f"{label}-top")
    inner = _insert(w, "folders", vault_id=vault, name=f"{label}-inner", parent_folder_id=top)
    _insert(w, "files", vault_id=vault, folder_id=top, name="a.txt", original_name="a.txt", size_bytes=3,
            storage_path=f"{vault}/files/{uuid.uuid4()}", is_encrypted=True)
    inner_file = _insert(w, "files", vault_id=vault, folder_id=inner, name="b.txt", original_name="b.txt",
                         size_bytes=4, storage_path=f"{vault}/files/{uuid.uuid4()}", is_encrypted=True)
    at = {"users": owner, "vaults": vault, "folders": inner, "files": inner_file}
    for name in naming_tables(w.md):
        row = _a_row(w, name, made, at)
        if row is not None:
            at[name] = row
    return vault


def _plain(value):
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, default=str)
    if isinstance(value, memoryview):
        return bytes(value).hex()
    if isinstance(value, bytes):
        return value.hex()
    return value


def every_row(engine) -> dict:
    """{table: its rows, sorted} for every table of the database, each row as text. A column of AT_THE_DELETION
    reads as whether it holds a value."""
    tables = sorted(sa.inspect(engine).get_table_names())
    found = {}
    with engine.connect() as c:
        for name in tables:
            result = c.execute(sa.text(f'SELECT * FROM "{name}"'))
            columns = list(result.keys())
            when = AT_THE_DELETION.get(name, ())
            found[name] = sorted(repr(tuple((v is not None) if col in when else _plain(v)
                                            for col, v in zip(columns, row))) for row in result)
    return found


def unlike(one: dict, other: dict) -> dict:
    """{table: (rows only in ``one``, rows only in ``other``)} for every table whose rows differ."""
    return {name: (sorted(set(one.get(name, ())) - set(other.get(name, ()))),
                   sorted(set(other.get(name, ())) - set(one.get(name, ()))))
            for name in sorted(set(one) | set(other)) if one.get(name) != other.get(name)}


def cleared_tables(md) -> set:
    """The naming tables whose every reference to TARGETS or to a naming table is ON DELETE SET NULL: their rows stay
    when the vault goes, with those references cleared (a chat attachment stays in its message, shown as no longer
    available)."""
    naming = naming_tables(md)
    reached = {*TARGETS, *naming}
    return {t.name for t in md.sorted_tables if t.name in naming
            and all(fk.ondelete == "SET NULL" for fk in t.foreign_keys if fk.column.table.name in reached)}


def not_reached(md, before: dict, after: dict) -> list:
    """The tables of TARGETS and naming_tables where the deletion took no row, or took every row (the other vault's
    too): empty when it reached every table and left the other vault's rows. In a table of cleared_tables every row
    stays: there the deletion must have changed some rows (the references it cleared) and left the others as they
    were (the other vault's)."""
    cleared = cleared_tables(md)

    def reached(name):
        if name in cleared:
            unchanged = len(set(after[name]) & set(before[name]))
            return len(after[name]) == len(before[name]) and 0 < unchanged < len(before[name])
        return 0 < len(after[name]) < len(before[name])
    return [name for name in (*TARGETS, *naming_tables(md)) if not reached(name)]


def _load(db, vault_id):
    """The vault in the session, as the deletion of a vault finds it there (VaultService.get_vault reads it first)."""
    from app.core.models import Vault
    return db.query(Vault).filter(Vault.id == vault_id).first()


def by_the_orms_cascades(db, vault_id, user) -> None:
    """The vault's rows deleted by the ORM's cascades (the Vault object deleted from the session), committed, as by
    ``user`` for what a kept row records."""
    from app.core import kept_tables
    vault = _load(db, vault_id)
    kept_tables.mark_deletes(db, "deleted", user)
    db.delete(vault)
    db.commit()


def _service(db):
    from app.core.authorization import PermissionService
    from app.services.vault_service import VaultService
    return VaultService(db, PermissionService(db))


def at_once(db, vault_id, user) -> None:
    _load(db, vault_id)
    _service(db).delete_vaults_rows_at_once([vault_id], user)
    db.commit()


def delete_vault_rows(db, vault_id, user) -> None:
    """What the deletion of a vault (POST /vaults/{id}/delete) runs for the rows."""
    _load(db, vault_id)
    _service(db).delete_vault_rows(vault_id, user)


DELETIONS = {"delete_vaults_rows_at_once": at_once, "delete_vault_rows": delete_vault_rows}
