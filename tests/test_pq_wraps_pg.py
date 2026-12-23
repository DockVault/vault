"""The records of post-quantum key wraps on a real PostgreSQL, in a throwaway container (docker): what only
PostgreSQL shows.

- the foreign keys: deleting an account takes its keys, key numbers, challenges, fetch records, web-only choice and
  reports, and every wrap sealed to its keys; the ids of who wrote, checked or closed something are cleared, the
  times kept; deleting a vault takes its team keys and wraps;
- the two partial unique indexes (one key in use, one waiting, per person and type), the unique key of a wrap with
  NULLS NOT DISTINCT, the lowercase hex of a link wrap's address, the checks of a wrap's kind, and the foreign keys
  that keep a wrap's component its recipient's;
- the start's statements on the tables as an earlier release made them: the columns added, the version-2 wrap
  columns nullable as a pair, a row of that release read as before, and a second start changing nothing; the
  touched tables then the same as in a new database;
- two commits, one ending a vault's hold and one starting another's, in either order: the second row as every
  vault says;
- the first row: written in the transaction of the first write, seen by nobody before its commit, and never after a
  rollback; it ends with its state; a release before 0.41.0 refuses to start on it and starts with the escape.

tests/test_pq_wraps_schema.py and tests/test_pq_markers.py hold the rest offline.
"""
import base64
import hashlib
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from datetime import datetime
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
import test_pq_wraps_schema as kinds  # noqa: E402  (the rows of each kind, refused and taken)

from app.api import api_server as api  # noqa: E402
from app.core import data_requirements as dr  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import pq_retire_marker  # noqa: E402
from app.core import recording_marker  # noqa: E402
from app.core import rollback_markers as rbm  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-pqwraps-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
_TEMPLATE = "pqwraps_template"
HYBRID = 0x0102
NOW = datetime(2026, 12, 20, 12, 0, 0)


@pytest.fixture(scope="module")
def server():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=pqwraps", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = "postgresql+psycopg2://postgres:" + _PG_PW + f"@127.0.0.1:{port}/" + "{}"
    admin = None
    try:
        last = None
        for _ in range(45):
            try:
                admin = create_engine(url.format("pqwraps"), isolation_level="AUTOCOMMIT")
                with admin.connect() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001 -- not up yet
                last = exc
                if admin is not None:
                    admin.dispose()
                admin = None
                time.sleep(1)
        if admin is None:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        with admin.connect() as c:
            c.execute(text(f"CREATE DATABASE {_TEMPLATE}"))
        made = create_engine(url.format(_TEMPLATE))
        try:
            m.Base.metadata.create_all(made)
        finally:
            made.dispose()
        yield SimpleNamespace(admin=admin, url=url)
    finally:
        if admin is not None:
            admin.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.fixture
def pg(server, monkeypatch):
    """An engine on a database of its own copied from the template; the build is 0.41.0."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.41.0")
    monkeypatch.setattr(rbm, "_utcnow", lambda: NOW)
    rbm.install()
    name = "pqw_" + secrets.token_hex(6)
    with server.admin.connect() as c:
        c.execute(text(f"CREATE DATABASE {name} TEMPLATE {_TEMPLATE}"))
    engine = create_engine(server.url.format(name), pool_size=5, max_overflow=5)
    try:
        yield SimpleNamespace(engine=engine, factory=sessionmaker(bind=engine, autocommit=False, autoflush=False))
    finally:
        engine.dispose()
        with server.admin.connect() as c:
            c.execute(text(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))


def _one(pg, sql, **params):
    with pg.engine.connect() as c:
        return c.execute(text(sql), params).scalar()


def _person(db, name="ada"):
    user = m.User(id=uuid.uuid4(), username=name + uuid.uuid4().hex[:6], password_hash="x", role=m.RoleEnum.USER,
                  is_active=True)
    db.add(user)
    db.flush()
    return user


def _fingerprint(suite, key) -> str:
    """A component's fingerprint as the server works it out (design section 3.4), over the key's text here."""
    data = key.encode()
    return hashlib.sha384(bytes([0x15]) + b"dv-fingerprint-sha384" + suite.to_bytes(2, "big")
                          + len(data).to_bytes(4, "big") + data).hexdigest()


def _component(db, user, *, status="active", generation=1, key=None):
    key = key or uuid.uuid4().hex
    row = m.UserKeyComponent(user_id=user.id, key_suite_id=HYBRID, generation=generation,
                             public_key=key, fingerprint=_fingerprint(HYBRID, key), status=status)
    db.add(row)
    db.flush()
    return row


def _vault(db, owner, **values):
    vault = m.Vault(id=uuid.uuid4(), name="v", owner_id=owner.id, type="zero_knowledge", **values)
    db.add(vault)
    db.flush()
    return vault


def _team(db, vault, created_by=None):
    row = m.VaultTeamKeyComponent(vault_id=vault.id, team_generation=1, role="wrap", key_suite_id=HYBRID,
                                  public_key=uuid.uuid4().hex, fingerprint="b" * 96, status="active",
                                  created_by=created_by)
    db.add(row)
    db.flush()
    return row


def _wrap(db, vault, *, user_component=None, team_component=None, **values):
    """A team data-key wrap sealed to ``team_component``, else a direct wrap sealed to ``user_component``; ``values``
    change any column."""
    row = dict(kind="team" if team_component else "direct", subject_type="vault", subject_id=vault.id,
               vault_id=vault.id, recipient_type="team" if team_component else "user",
               recipient_id=vault.id if team_component else user_component.user_id,
               recipient_user_component_id=user_component.id if user_component else None,
               recipient_team_component_id=team_component.id if team_component else None,
               epoch=1, wrap_suite_id=0x0204, blob="x")
    row.update(values)
    row = m.KeyWrap(**row)
    db.add(row)
    db.flush()
    return row


def _count(pg, table, where="TRUE", **params):
    return _one(pg, f"SELECT count(*) FROM {table} WHERE {where}", **params)


def _names(pg, where) -> list:
    """The names of the constraints ``where`` picks, in order."""
    with pg.engine.connect() as c:
        return [r[0] for r in c.execute(text(f"SELECT conname FROM pg_constraint WHERE {where} ORDER BY conname"))]


# --------------------------------------------------------------------------- the foreign keys

def test_deleting_an_account_takes_its_keys_and_clears_its_id_elsewhere(pg):
    """Mutations: a foreign key without ON DELETE (the delete fails), or CASCADE where SET NULL (the team wrap
    goes): caught."""
    db = pg.factory()
    ada, bob = _person(db), _person(db, "bob")
    vault = _vault(db, bob)
    team = _team(db, vault)
    comp = _component(db, ada)
    sealed_to_ada = _wrap(db, vault, user_component=comp)
    by_ada = _wrap(db, vault, team_component=team, created_by=ada.id, verified_by=ada.id, verified_at=NOW)
    db.add(m.UserKeyGeneration(user_id=ada.id, key_suite_id=HYBRID, last_generation=1))
    db.add(m.ZkAccountChallenge(user_id=ada.id, op=7, component_id=comp.id, challenge_sealed="c",
                                server_private_key_sealed="k", nonce="n", expires_at=NOW))
    db.add(m.ZkEnvelopeFetch(user_id=ada.id, client_kind="token", client_ref="t1", client_name="curl"))
    db.add(m.ZkWebOnlyChoice(user_id=ada.id))
    db.add(m.KeyWrapReport(wrap_id=by_ada.id, reporter_id=ada.id, wrap_sha256="0" * 64, state="open"))
    db.add(m.KeyWrapReport(wrap_id=by_ada.id, reporter_id=bob.id, wrap_sha256="0" * 64, state="closed",
                           closed_by=ada.id, closed_at=NOW))
    db.commit()
    ids = {"a": ada.id, "w": sealed_to_ada.id, "t": by_ada.id}
    bob_id = bob.id
    db.close()
    with pg.engine.begin() as c:
        c.execute(text("DELETE FROM users WHERE id = :a"), ids)
    for table in ("user_key_components", "user_key_generations", "zk_account_challenges", "zk_envelope_fetches",
                  "zk_web_only_choices"):
        assert _count(pg, table, "user_id = :a", **ids) == 0, table
    assert _count(pg, "key_wraps", "id = :w", **ids) == 0, "a wrap sealed to the account's key goes with it"
    with pg.engine.connect() as c:
        kept = c.execute(text("SELECT created_by, verified_by, verified_at FROM key_wraps WHERE id = :t"), ids).one()
        reports = c.execute(text("SELECT reporter_id, closed_by, closed_at FROM key_wrap_reports")).all()
    assert kept == (None, None, NOW), "a team wrap stays; who wrote and checked it is cleared, the time kept"
    assert reports == [(bob_id, None, NOW)], "the account's report goes; its close of another's is cleared"


def test_a_kept_wrap_sealed_to_a_retired_key_goes_with_the_account_and_with_its_vault(pg):
    """A wrap kept, its component retired, as the last form of its epoch (design section 3.3) stays while its
    component does, and goes with the account (erasure deletes the components, and the wrap with its component) or
    the vault. On PostgreSQL too, only a direct or team private-key wrap is kept."""
    db = pg.factory()
    ada, bob = _person(db), _person(db, "bob")
    vault, other = _vault(db, bob), _vault(db, bob)
    comp = _component(db, ada, status="retired")
    kept = _wrap(db, vault, user_component=comp, kept_at=NOW)
    _wrap(db, other, user_component=comp, kind="teampriv", kept_at=NOW)
    db.commit()
    with pytest.raises(IntegrityError, match="ck_key_wrap_kept_kind"):
        _wrap(db, vault, user_component=comp, kind="index", epoch=2, kept_at=NOW)
    db.rollback()
    ids = {"a": ada.id, "w": kept.id, "v": other.id}
    db.close()
    assert _count(pg, "key_wraps", "kept_at IS NOT NULL") == 2
    with pg.engine.begin() as c:
        c.execute(text("DELETE FROM vaults WHERE id = :v"), ids)
    assert _count(pg, "key_wraps", "kept_at IS NOT NULL") == 1, "a kept wrap goes with its vault"
    with pg.engine.begin() as c:
        c.execute(text("DELETE FROM users WHERE id = :a"), ids)
    assert _count(pg, "key_wraps", "id = :w", **ids) == 0, "a kept wrap goes with the account"


def test_deleting_the_writer_of_team_keys_keeps_them_and_clears_who_wrote_them(pg):
    """Mutation: CASCADE in place of SET NULL (the components go), or no ON DELETE (the delete fails): caught."""
    db = pg.factory()
    ada, bob = _person(db), _person(db, "bob")
    vault = _vault(db, bob)
    team = _team(db, vault, created_by=ada.id)
    db.commit()
    ids = {"a": ada.id, "t": team.id}
    db.close()
    with pg.engine.begin() as c:
        c.execute(text("DELETE FROM users WHERE id = :a"), ids)
    with pg.engine.connect() as c:
        kept = c.execute(text("SELECT created_by, status FROM vault_team_key_components WHERE id = :t"), ids).one()
    assert kept == (None, "active")


def test_a_members_row_counts_each_time_it_is_switched_on(pg):
    """On PostgreSQL: made active 1, off and on 2; switched off elsewhere and on here without reading it: 3; on
    again while on, unread: still 3 (the UPDATE decides from the row). Mutations: the listener gone, or the CASE
    dropped: caught."""
    db, other = pg.factory(), pg.factory()
    ada = _person(db)
    vault = _vault(db, ada)
    row = m.VaultMemberKey(vault_id=vault.id, user_id=ada.id, wrapped_dek="w", ephemeral_public_key="e")
    db.add(row)
    db.commit()
    assert row.activation_count == 1
    row.is_active = False
    db.commit()
    row.is_active = True
    db.commit()
    assert row.activation_count == 2
    rid = row.id
    db.expire(row)
    other.query(m.VaultMemberKey).filter_by(id=rid).update({"is_active": False})
    other.commit()
    row.is_active = True
    db.commit()
    assert row.activation_count == 3
    db.expire(row)
    row.is_active = True
    db.commit()
    assert _one(pg, "SELECT activation_count FROM vault_member_keys WHERE id = :i", i=rid) == 3
    other.close()


def test_deleting_a_vault_takes_its_team_keys_and_wraps(pg):
    db = pg.factory()
    ada = _person(db)
    vault = _vault(db, ada)
    team = _team(db, vault)
    wrap = _wrap(db, vault, team_component=team)
    db.add(m.KeyWrapReport(wrap_id=wrap.id, reporter_id=ada.id, wrap_sha256="0" * 64, state="recorded"))
    db.commit()
    vid = vault.id
    db.close()
    with pg.engine.begin() as c:
        c.execute(text("DELETE FROM vaults WHERE id = :v"), {"v": vid})
    for table in ("vault_team_key_components", "key_wraps", "key_wrap_reports"):
        assert _count(pg, table) == 0, table
    assert _count(pg, "users") == 1


def test_a_retired_component_takes_its_wraps_when_it_is_deleted(pg):
    db = pg.factory()
    ada = _person(db)
    vault = _vault(db, ada)
    comp = _component(db, ada)
    _wrap(db, vault, user_component=comp)
    db.add(m.ZkAccountChallenge(user_id=ada.id, op=7, component_id=comp.id, challenge_sealed="c",
                                server_private_key_sealed="k", nonce="n", expires_at=NOW))
    db.commit()
    db.delete(comp)
    db.commit()
    assert (_count(pg, "key_wraps"), _count(pg, "zk_account_challenges")) == (0, 0)


# --------------------------------------------------------------------------- what PostgreSQL enforces

def test_a_key_longer_than_a_btree_entry_goes_in_once(pg):
    """A public key of 3,456 characters (an ML-DSA-87 key in base64, longer than the 2,704 bytes of a btree entry)
    is kept, and the same key a second time is refused by its fingerprint, which the server works out. Mutation: the
    unique key on the public key again (index row size exceeds the btree maximum): caught."""
    key = base64.b64encode(secrets.token_bytes(2592)).decode()
    assert len(key) == 3456
    db = pg.factory()
    ada = _person(db)
    _component(db, ada, status="retired", generation=1, key=key)
    db.commit()
    with pytest.raises(IntegrityError, match="uq_user_key_component_fingerprint"):
        _component(db, ada, status="retired", generation=2, key=key)
    db.rollback()
    assert _count(pg, "user_key_components", "length(public_key) = 3456") == 1


@pytest.mark.parametrize("status", ["active", "pending-pop"])
def test_one_key_in_use_and_one_waiting_per_person_and_type(pg, status):
    db = pg.factory()
    ada = _person(db)
    _component(db, ada, status=status, generation=1)
    _component(db, ada, status="retired", generation=2)
    _component(db, ada, status="retired", generation=3)
    db.commit()
    with pytest.raises(IntegrityError, match="uq_user_key_component_"):
        _component(db, ada, status=status, generation=4)
    db.rollback()


def test_a_wrap_is_stored_once_with_its_empty_component_column_counted_equal(pg):
    """NULLS NOT DISTINCT: the empty team column of two wraps to one person's key counts as the same. Another suite or
    another epoch is another row. Mutations: the option dropped, or the epoch taken out of the key: caught."""
    db = pg.factory()
    ada = _person(db)
    vault = _vault(db, ada)
    comp = _component(db, ada)
    _wrap(db, vault, user_component=comp)
    db.commit()
    with pytest.raises(IntegrityError, match="uq_key_wrap"):
        _wrap(db, vault, user_component=comp)
    db.rollback()
    _wrap(db, vault, user_component=comp, wrap_suite_id=0x0205)
    _wrap(db, vault, user_component=comp, epoch=2)
    db.commit()


def _kinds(db):
    """What the rows of tests/test_pq_wraps_schema.py name, and another vault's team component."""
    ada = _person(db)
    comp = _component(db, ada)
    vault, other = _vault(db, ada), _vault(db, ada)
    return SimpleNamespace(ada=ada, bob=_person(db, "bob"), comp=comp, vault=vault, other=other,
                           team=_team(db, vault), other_team=_team(db, other), link=uuid.uuid4())


def _kind_row(db, w, values):
    row = dict(kind="direct", subject_type="vault", subject_id=w.vault.id, vault_id=w.vault.id, recipient_type="user",
               recipient_id=w.ada.id, recipient_user_component_id=w.comp.id, epoch=1, wrap_suite_id=0x0204, blob="x")
    row.update(values)
    db.add(m.KeyWrap(**row))
    db.flush()


@pytest.mark.parametrize("name", sorted(kinds.ALLOWED))
def test_each_kind_of_row_the_design_has_is_taken_on_postgresql(pg, name):
    db = pg.factory()
    w = _kinds(db)
    _kind_row(db, w, kinds.ALLOWED[name](w))
    db.commit()


# On PostgreSQL alone (SQLite here does not enforce foreign keys): a component that is not the recipient's.
NOT_THE_RECIPIENTS = {
    "another person's component": (lambda w: {"recipient_id": w.bob.id}, "fk_key_wrap_user_component_owner"),
    "another vault's team component": (
        lambda w: {**kinds._team_row(w), "recipient_team_component_id": w.other_team.id},
        "fk_key_wrap_team_component_vault"),
}


@pytest.mark.parametrize("name", sorted(kinds.REFUSED) + sorted(NOT_THE_RECIPIENTS))
def test_a_row_of_no_kind_the_design_has_is_refused_on_postgresql(pg, name):
    """Each case breaks one rule, so its own check or foreign key refuses it. Mutations: any check of a wrap's kind,
    or either composite foreign key, gone: caught."""
    db = pg.factory()
    w = _kinds(db)
    db.commit()
    values, rule = {**kinds.REFUSED, **NOT_THE_RECIPIENTS}[name]
    with pytest.raises(IntegrityError, match=rule):
        _kind_row(db, w, values(w))
    db.rollback()


@pytest.mark.parametrize("value, ok", [("ab" * 32, True), ("AB" * 32, False), ("ab" * 31, False),
                                       ("g" * 64, False)])
def test_a_link_wrap_names_the_sha256_of_its_address_in_lowercase_hex(pg, value, ok):
    db = pg.factory()
    ada = _person(db)
    vault = _vault(db, ada)
    comp = _component(db, ada)
    db.commit()
    if ok:
        _wrap(db, vault, user_component=comp, kind="linktoken", epoch=0, link_token_sha256=value)
        db.commit()
        return
    with pytest.raises(IntegrityError, match="ck_key_wrap_link_token_hex"):
        _wrap(db, vault, user_component=comp, kind="linktoken", epoch=0, link_token_sha256=value)
    db.rollback()


# --------------------------------------------------------------------------- the start on an earlier release's tables

_OLDER = (
    "ALTER TABLE vaults DROP COLUMN pq_state, DROP COLUMN v3_only_epoch, DROP COLUMN retirement_epoch, "
    "DROP COLUMN v2_removed_at",
    # As an earlier build of this release made the reports' table.
    "ALTER TABLE key_wrap_reports DROP COLUMN reporter_key_row_activation",
    "ALTER TABLE vault_member_keys DROP CONSTRAINT ck_vault_member_key_v2_pair, DROP COLUMN retired_at, "
    "DROP COLUMN activation_count, ALTER COLUMN encrypted_dek SET NOT NULL, "
    "ALTER COLUMN ephemeral_public_key SET NOT NULL",
    "ALTER TABLE vault_member_index_keys DROP CONSTRAINT ck_vault_member_index_key_v2_pair, DROP COLUMN retired_at, "
    "ALTER COLUMN encrypted_index_key SET NOT NULL, ALTER COLUMN ephemeral_public_key SET NOT NULL",
    # As an earlier build of this release made the wraps: no check of their kind or recipient, and the five columns
    # that name an account or a component without an index.
    "ALTER TABLE key_wraps DROP CONSTRAINT ck_key_wrap_subject, DROP CONSTRAINT ck_key_wrap_link_epoch, "
    "DROP CONSTRAINT ck_key_wrap_team_kind, DROP CONSTRAINT ck_key_wrap_team_component, "
    "DROP CONSTRAINT fk_key_wrap_user_component_owner, DROP CONSTRAINT fk_key_wrap_team_component_vault",
    "ALTER TABLE vault_team_key_components DROP CONSTRAINT uq_vault_team_key_component_vault",
    "DROP INDEX idx_key_wrap_created_by, idx_key_wrap_verified_by, idx_key_wrap_report_closed_by, "
    "idx_vault_team_key_component_created_by, idx_zk_account_challenge_component",
    # As an earlier build of this release made a person's keys: unique on the key itself.
    "ALTER TABLE user_key_components DROP CONSTRAINT uq_user_key_component_fingerprint, "
    "DROP CONSTRAINT uq_user_key_component_owner, "
    "ADD CONSTRAINT uq_user_key_component_public_key UNIQUE (user_id, key_suite_id, public_key)",
)


def _nullable(pg, table, column):
    return _one(pg, "SELECT is_nullable FROM information_schema.columns WHERE table_name = :t AND column_name = :c",
                t=table, c=column)


def test_the_start_brings_an_earlier_releases_tables_to_the_models(pg):
    """Each statement of PQ_KEY_WRAPS_DDL, run as the start runs them, twice: the columns there, the four version-2
    columns nullable, both pair checks in place, a row of that release read as before. Mutations: a statement
    dropped, or a check that is not added where it is missing: caught."""
    db = pg.factory()
    ada = _person(db)
    vid = _vault(db, ada).id
    db.commit()
    with pg.engine.begin() as c:
        for statement in _OLDER:
            c.execute(text(statement))
    db.execute(text("INSERT INTO vault_member_keys (id, vault_id, user_id, encrypted_dek, ephemeral_public_key, "
                    "key_version, is_active) VALUES (:i, :v, :u, 'wrapped', 'eph', 1, true)"),
               {"i": uuid.uuid4(), "v": vid, "u": ada.id})
    db.commit()
    db.close()
    assert _nullable(pg, "vault_member_keys", "encrypted_dek") == "NO"
    assert _count(pg, "pg_indexes", "indexname = 'idx_vault_member_key_retired'") == 0
    assert _names(pg, "conname LIKE 'uq_user_key_component_%'") == [
        "uq_user_key_component_generation", "uq_user_key_component_public_key"]
    for _ in range(2):
        for statement in api.PQ_KEY_WRAPS_DDL:
            with pg.engine.begin() as c:
                c.execute(text(statement))
    for table, column in (("vault_member_keys", "encrypted_dek"), ("vault_member_keys", "ephemeral_public_key"),
                          ("vault_member_index_keys", "encrypted_index_key"),
                          ("vault_member_index_keys", "ephemeral_public_key"), ("vault_member_keys", "retired_at"),
                          ("vault_member_index_keys", "retired_at"), ("vaults", "pq_state"),
                          ("vaults", "v3_only_epoch"), ("vaults", "retirement_epoch"), ("vaults", "v2_removed_at"),
                          ("key_wrap_reports", "reporter_key_row_activation")):
        assert _nullable(pg, table, column) == "YES", (table, column)
    assert _count(pg, "pg_constraint", "conname LIKE 'ck_vault_member%_v2_pair'") == 2
    assert _count(pg, "pg_indexes", "indexname = 'idx_vault_member_key_retired'") == 1
    assert _names(pg, "conname LIKE 'uq_user_key_component_%'") == [
        "uq_user_key_component_fingerprint", "uq_user_key_component_generation", "uq_user_key_component_owner"]
    assert set(_names(pg, "conrelid = 'key_wraps'::regclass AND contype IN ('c', 'f')")) == {
        "ck_key_wrap_epoch", "ck_key_wrap_kind", "ck_key_wrap_link_epoch", "ck_key_wrap_link_token",
        "ck_key_wrap_link_token_hex", "ck_key_wrap_one_component", "ck_key_wrap_recipient_type",
        "ck_key_wrap_subject", "ck_key_wrap_team_component", "ck_key_wrap_team_kind",
        "fk_key_wrap_team_component_vault", "fk_key_wrap_user_component_owner", "key_wraps_created_by_fkey",
        "key_wraps_recipient_team_component_id_fkey", "key_wraps_recipient_user_component_id_fkey",
        "key_wraps_vault_id_fkey", "key_wraps_verified_by_fkey"}
    db = pg.factory()
    (row,) = db.query(m.VaultMemberKey).all()
    assert (row.wrapped_dek, row.ephemeral_public_key, row.retired_at, row.activation_count) == (
        "wrapped", "eph", None, 1), "a row written before counts as activated once"
    row.encrypted_dek = None
    with pytest.raises(IntegrityError, match="ck_vault_member_key_v2_pair"):
        db.commit()
    db.rollback()
    row.encrypted_dek, row.ephemeral_public_key, row.retired_at = None, None, NOW
    db.commit()


_SHAPE = {
    "columns": "SELECT column_name, data_type, character_maximum_length, is_nullable, column_default "
               "FROM information_schema.columns WHERE table_name = :t ORDER BY column_name",
    "constraints": "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = CAST(:t AS regclass) "
                   "ORDER BY conname",
    "indexes": "SELECT indexname, indexdef FROM pg_indexes WHERE tablename = :t ORDER BY indexname",
}


def _shape(engine, tables) -> dict:
    with engine.connect() as c:
        return {(table, part): [tuple(r) for r in c.execute(text(sql), {"t": table}).all()]
                for table in tables for part, sql in _SHAPE.items()}


def _started(engine) -> None:
    for statement in api.PQ_KEY_WRAPS_DDL:
        with engine.begin() as c:
            c.execute(text(statement))


def test_a_new_database_and_one_an_earlier_release_made_end_with_the_same_tables(pg, server):
    """The start on the tables an earlier release made (and on a report table an earlier build of this release
    made) gives each touched table the columns, types, defaults, checks and indexes a new database has; a second
    start changes nothing. Mutation: a statement that makes a column, a check or an index otherwise than the models
    do: caught."""
    tables = ("vaults", "vault_member_keys", "vault_member_index_keys", "key_wrap_reports", "user_key_components",
              "key_wraps", "vault_team_key_components", "zk_account_challenges")
    _started(pg.engine)
    fresh = _shape(pg.engine, tables)
    name = "pqw_" + secrets.token_hex(6)
    with server.admin.connect() as c:
        c.execute(text(f"CREATE DATABASE {name} TEMPLATE {_TEMPLATE}"))
    older = create_engine(server.url.format(name))
    try:
        with older.begin() as c:
            for statement in _OLDER:
                c.execute(text(statement))
        assert _shape(older, tables) != fresh
        _started(older)
        assert _shape(older, tables) == fresh
        _started(older)
        assert _shape(older, tables) == fresh
    finally:
        older.dispose()
        with server.admin.connect() as c:
            c.execute(text(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))


def test_two_commits_each_ending_or_starting_one_vault_leave_the_row_as_every_vault_says(pg):
    """The commit that ends one vault's hold asks the other vaults only as committed; a vault that starts holding in
    a transaction still open is answered by that transaction's own commit. In either order the row ends there."""
    for first in ("ends", "starts"):
        db, other = pg.factory(), pg.factory()
        ada = _person(db)
        held = _vault(db, ada, dek_version=2, v3_only_epoch=2)
        later = _vault(db, ada, dek_version=1)
        db.commit()
        assert _row(pg, rbm.PQ_ONLY_VAULTS) == "0.41.0"
        db.get(m.Vault, held.id).dek_version = 3            # an older release's classical rotation: held ends
        db.flush()
        other.get(m.Vault, later.id).v3_only_epoch = 1      # later starts, its own epoch made version-3 only
        other.flush()
        for session in ((db, other) if first == "ends" else (other, db)):
            session.commit()
        assert _row(pg, rbm.PQ_ONLY_VAULTS) == "0.41.0", first
        check = pg.factory()
        assert pq_retire_marker.holds(check), first
        check.close()
        for session in (db, other):
            session.close()
        with pg.engine.begin() as c:
            c.execute(text("DELETE FROM vaults"))
            c.execute(text("DELETE FROM data_requirements"))


# --------------------------------------------------------------------------- the first row

def _row(pg, key):
    if not _one(pg, "SELECT to_regclass('data_requirements') IS NOT NULL"):
        return None
    return _one(pg, "SELECT requires_at_least FROM data_requirements WHERE key = :k", k=key)


def test_the_first_hybrid_key_writes_the_row_in_its_transaction_and_nobody_sees_it_before(pg, monkeypatch):
    """While the first key's transaction is open after the row is written, another connection sees neither; after
    its commit both. Mutation: syncing in an after-commit hook instead: caught (the row is written outside the
    transaction, so it is seen before the key's commit returns, or not at all)."""
    db = pg.factory()
    ada = _person(db)
    db.commit()
    seen = []
    real = rbm.sync

    def watched(session, key, **kw):
        there = real(session, key, **kw)
        if key == rbm.PQ_WRAPS:
            seen.append((there, _row(pg, key), _count(pg, "user_key_components")))
        return there
    monkeypatch.setattr(rbm, "sync", watched)
    _component(db, ada, status="pending-pop")
    db.commit()
    assert seen == [(True, None, 0)], "written in the key's transaction, before its commit"
    assert _row(pg, rbm.PQ_WRAPS) == "0.41.0"


def test_a_first_key_rolled_back_leaves_no_row_and_the_row_ends_with_the_last_key(pg):
    db = pg.factory()
    ada = _person(db)
    db.commit()
    _component(db, ada)
    db.rollback()
    db.commit()
    assert _row(pg, rbm.PQ_WRAPS) is None
    comp = _component(db, ada)
    db.commit()
    assert _row(pg, rbm.PQ_WRAPS) == "0.41.0"
    db.delete(comp)
    db.commit()
    assert _row(pg, rbm.PQ_WRAPS) is None


def test_deleting_the_account_that_held_an_epochs_last_version_2_wrap_starts_the_row_in_its_transaction(pg):
    """The database's cascade deletes a deleted account's member rows, which no listener sees. A vault whose name is
    sealed under epoch 2, while only bob's row wraps epoch 2 for an earlier release, holds once bob's account is
    deleted: the row is there when the deletion commits, not at the next start or pass of the pruner. Mutation: the
    accounts' rule without that row: caught."""
    from app.core import kept_chats, kept_tables
    db = pg.factory()
    kept_tables.install(db)             # the question reads the kept tables, as the start installs them
    kept_chats.install(db)
    db.commit()
    ada, bob = _person(db), _person(db, "bob")
    vault = _vault(db, ada, dek_version=4, v3_only_epoch=3, enc_name="zk2:sealed", name_key_version=2)
    db.add(m.VaultMemberKey(vault_id=vault.id, user_id=bob.id, key_version=2, wrapped_dek="w",
                            ephemeral_public_key="e"))
    db.commit()
    assert _row(pg, rbm.PQ_ONLY_VAULTS) is None
    db.delete(db.get(m.User, bob.id))
    db.commit()
    assert _count(pg, "vault_member_keys") == 0, "gone by the database's cascade"
    assert _row(pg, rbm.PQ_ONLY_VAULTS) == "0.41.0"


def test_a_vault_made_without_version_2_wraps_stops_an_earlier_release(pg):
    db = pg.factory()
    ada = _person(db)
    _vault(db, ada, v3_only_epoch=1)
    db.add(m.UserKeyComponent(user_id=ada.id, key_suite_id=HYBRID, generation=1, public_key="k",
                              fingerprint="a" * 96, status="active"))
    db.commit()
    with pg.engine.connect() as c:
        with pytest.raises(dr.NewerDataRefusal) as refused:
            dr.check(c, "0.40.0", allow=False)
        for key in (rbm.PQ_WRAPS, rbm.PQ_ONLY_VAULTS):
            assert f"({key}): {rbm.texts(key)[0]}" in str(refused.value), key
        assert {r.key for r in dr.check(c, "0.40.0", allow=True)} >= {rbm.PQ_WRAPS, rbm.PQ_ONLY_VAULTS}
        dr.check(c, "0.41.0", allow=False)
