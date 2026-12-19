"""A vault's rows deleted in a few statements leave the database as the ORM's cascades leave it, row for row, on a real
PostgreSQL in a throwaway container (docker): tests/test_vault_rows_deleted_alike.py's comparison, with the
retired-id triggers (the start's own statements, as tests/test_deleted_vault_dirs_pg.py slices them from
app/api/api_server.py) and the legal hold's kept tables and triggers installed as a deployment's start installs them.

The seeded database is the template of the others: the ORM's cascades delete the vault's rows in one copy, each
deletion under test in a copy of its own, and every table of each copy must hold the reference's rows (the time a
retired id was written read as whether it was).

A vault a legal hold keeps is refused alike: by each way, the vaults trigger refuses its deletion with the hint the
deletion of a vault answers 409 for (hold_refusals.is_trigger_refusal), and once rolled back every row is there.
"""
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _vault_rows as vr  # noqa: E402
from _throwaway_pg import reclaim_stale  # noqa: E402
from test_deleted_vault_dirs_pg import _retire_trigger_statements  # noqa: E402
from test_host_accounts import _person  # noqa: E402
from app.core import hold_refusals  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-rowsalike-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
SEEDED = "seeded"


def _url(port, database):
    return f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/{database}"


def _copy_of_the_seeded(pg, name):
    """A new database ``name``, a copy of the seeded one; its engine."""
    with pg.admin.connect() as c:
        c.execute(text(f'CREATE DATABASE "{name}" TEMPLATE "{SEEDED}"'))
    return create_engine(_url(pg.port, name))


def _drop(pg, engine, name):
    engine.dispose()
    with pg.admin.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{name}"'))


@pytest.fixture(scope="module")
def pg():
    """The container, the seeded database (two vaults, each with a row in every table that names it) and the rows the
    ORM's cascades leave of it once one vault's rows are deleted."""
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", f"POSTGRES_DB={SEEDED}", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    admin = seeded = None
    try:
        last = None
        for _ in range(45):
            try:
                admin = create_engine(_url(port, "postgres"), isolation_level="AUTOCOMMIT")
                with admin.connect() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as error:  # noqa: BLE001
                last = error
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        seeded = create_engine(_url(port, SEEDED))
        m.Base.metadata.create_all(seeded)
        from app.core import kept_chats, kept_tables
        with sessionmaker(bind=seeded)() as db:
            for statement in _retire_trigger_statements():
                db.execute(text(statement))
            kept_tables.install(db)
            kept_chats.install(db)          # the files' trigger reads the chats' kept table, as the start installs both
            db.commit()
        w = SimpleNamespace(engine=seeded, md=m.Base.metadata, factory=sessionmaker(bind=seeded))
        owner, other = _person(w, "olga"), _person(w, "otto")
        made = {}
        goes = vr.seed(w, owner, "goes", made)
        vr.seed(w, other, "stays", made)
        before = vr.every_row(seeded)
        seeded.dispose()
        pg = SimpleNamespace(admin=admin, port=port, owner=owner, goes=goes, before=before)
        reference = _copy_of_the_seeded(pg, "by_the_orm")
        try:
            with sessionmaker(bind=reference)() as db:
                vr.by_the_orms_cascades(db, goes, db.get(m.User, owner))
            pg.by_the_orm = vr.every_row(reference)
        finally:
            _drop(pg, reference, "by_the_orm")
        yield pg
    finally:
        for engine in (seeded, admin):
            if engine is not None:
                engine.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.mark.parametrize("deletion", sorted(vr.DELETIONS))
def test_a_vaults_rows_deleted_are_the_rows_the_orms_cascades_delete_row_for_row(pg, deletion):
    naming = vr.naming_tables(m.Base.metadata)
    assert [n for n in (*vr.TARGETS, *naming) if len(pg.before[n]) < 2] == [], "a row of each vault in every table"
    assert vr.not_reached(m.Base.metadata, pg.before, pg.by_the_orm) == []
    # The retired-id triggers ran: the vault, its folders and its files are retired, with the time they were.
    assert sum(row.endswith(", True)") for row in pg.by_the_orm["retired_object_ids"]) == 5
    name = "by_" + uuid.uuid4().hex[:12]
    copy = _copy_of_the_seeded(pg, name)
    try:
        with sessionmaker(bind=copy)() as db:
            vr.DELETIONS[deletion](db, pg.goes, db.get(m.User, pg.owner))
        by_it = vr.every_row(copy)
    finally:
        _drop(pg, copy, name)
    assert vr.unlike(pg.by_the_orm, by_it) == {}


REFUSED = {"by_the_orms_cascades": vr.by_the_orms_cascades, **vr.DELETIONS}


def _hold(engine, vault_id, auditor):
    """A legal hold on ``vault_id``: a case and its hold row (no foreign key to the vault, as a hold outlives it)."""
    case_id = uuid.uuid4()
    with engine.begin() as c:
        c.execute(text("INSERT INTO compliance_cases (id, status, purpose, legal_basis, lia_reference, auditor_id, "
                       "auditor_username, justification_enc, owner_note_enc, hold_requested, access_days, "
                       "requested_at, created_at, updated_at) VALUES (:id, 'hold_only', 'litigation_hold', "
                       "'legal_obligation', 'LIA-1', :auditor, 'uma', 'sealed', 'sealed', true, 0, now(), now(), "
                       "now())"), {"id": case_id, "auditor": auditor})
        c.execute(text("INSERT INTO legal_hold_vaults (case_id, vault_id, placed_by_username, placed_at) "
                       "VALUES (:c, :v, 'a', now())"), {"c": case_id, "v": vault_id})


@pytest.mark.parametrize("deletion", sorted(REFUSED))
def test_a_held_vaults_rows_are_refused_alike_and_none_goes(pg, deletion):
    """A hold placed on the vault after the deletion of a vault asked (hold_refusals.vault_keeping): its rows go in a
    few statements, so the vaults trigger refuses as the statement runs, not at the commit, as it does through the
    ORM's cascades. Each way raises what is_trigger_refusal reads as the trigger's refusal, and nothing is deleted."""
    name = "held_" + uuid.uuid4().hex[:12]
    copy = _copy_of_the_seeded(pg, name)
    try:
        _hold(copy, pg.goes, pg.owner)
        held = vr.every_row(copy)
        with sessionmaker(bind=copy)() as db:
            with pytest.raises(Exception) as refused:
                REFUSED[deletion](db, pg.goes, db.get(m.User, pg.owner))
            db.rollback()
        after = vr.every_row(copy)
    finally:
        _drop(pg, copy, name)
    assert hold_refusals.is_trigger_refusal(refused.value), repr(refused.value)
    assert len(held["legal_hold_vaults"]) == 1
    assert vr.unlike(held, after) == {}
