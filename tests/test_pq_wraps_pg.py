"""The records of post-quantum key wraps on a real PostgreSQL, in a throwaway container (docker): what only
PostgreSQL shows.

- the foreign keys: deleting an account takes its keys, key numbers, challenges, fetch records, web-only choice and
  reports, and every wrap sealed to its keys; the ids of who wrote, checked or closed something are cleared, the
  times kept; deleting a vault takes its team keys and wraps;
- the two partial unique indexes (one key in use, one waiting, per person and type), the two unique keys of a
  wrap's place, the lowercase hex of a link wrap's address, the checks of a wrap's kind, and the foreign keys that
  keep a wrap's component its recipient's and active: a row sealed to a component not active, a reset racing a
  back-fill, and a team component deleted under its rows are refused;
- the start's statements on the tables as an earlier release made them, and as the build before this one made
  them: the columns added, the version-2 wrap columns nullable as a pair, a row of that release read as before,
  the former keys replaced under new names, and a second start changing nothing; the touched tables then the same
  as in a new database; a kept wrap sealed to a retired key left as it was;
- two commits, one ending a vault's hold and one starting another's, in either order: the second row as every
  vault says;
- the first row: written in the transaction of the first write, seen by nobody before its commit, and never after a
  rollback; it ends with its state; a release before 0.41.0 refuses to start on it and starts with the escape;
- whether a failure report stands, asked under the vault row lock: judged on the rows as another transaction left
  them after the request first read them, and on the request's own changes not yet flushed, which its commit keeps.

tests/test_pq_wraps_schema.py and tests/test_pq_markers.py hold the rest offline.
"""
import base64
import dataclasses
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
import test_key_wrap_report_stands as standing  # noqa: E402  (whether a report stands, under the lock)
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
BLOB = kinds.BLOB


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
                             public_key=key, fingerprint=_fingerprint(HYBRID, key), status=status,
                             retired_at=NOW if status == "retired" else None)
    db.add(row)
    db.flush()
    return row


def _vault(db, owner, **values):
    vault = m.Vault(id=uuid.uuid4(), name="v", owner_id=owner.id, type="zero_knowledge", **values)
    db.add(vault)
    db.flush()
    return vault


def _team(db, vault, created_by=None, *, generation=1, status="active"):
    row = m.VaultTeamKeyComponent(vault_id=vault.id, team_generation=generation, role="wrap", key_suite_id=HYBRID,
                                  public_key=uuid.uuid4().hex, fingerprint="b" * 96, status=status,
                                  created_by=created_by, retired_at=NOW if status == "retired" else None)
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
               epoch=1, wrap_suite_id=0x0204, blob=BLOB)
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
    db.add(m.KeyWrapReport(wrap_id=by_ada.id, vault_id=vault.id, reporter_id=ada.id, wrap_sha256="0" * 64,
                           state="open"))
    db.add(m.KeyWrapReport(wrap_id=by_ada.id, vault_id=vault.id, reporter_id=bob.id, wrap_sha256="0" * 64,
                           state="closed", closed_by=ada.id, closed_at=NOW))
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
    """A wrap kept when its person gave up its component (design section 3.3) stays while its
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


def test_the_start_never_deletes_a_kept_wrap_sealed_to_a_retired_key(pg):
    """The start's deletion never deletes a kept row (design section 3.3): a direct and a team private-key wrap kept
    when their person gave up their key, sealed to a component retired since, come through the start's
    statements, run twice, and the rollback markers brought in line, as they were. Mutation: a start statement that
    deletes the wraps sealed to a retired component, or every wrap below the current epoch: caught."""
    db = pg.factory()
    ada = _person(db)
    vault = _vault(db, _person(db, "bob"), dek_version=3)
    comp = _component(db, ada)
    _wrap(db, vault, user_component=comp, kept_at=NOW)
    _wrap(db, vault, user_component=comp, kind="teampriv", kept_at=NOW)
    db.commit()
    comp.status, comp.retired_at = "retired", NOW
    db.commit()
    comp_id = comp.id
    db.close()
    columns = "id, kind, epoch, recipient_user_component_id, kept_at, blob, recipient_user_component_state"

    def rows():
        with pg.engine.connect() as c:
            return sorted(tuple(r) for r in c.execute(text(f"SELECT {columns} FROM key_wraps")))
    before = rows()
    assert len(before) == 2 and all(r[4] == NOW and r[6] is None for r in before)
    for _ in range(2):
        _started(pg.engine)
        session = pg.factory()
        try:
            rbm.sync_all(session, now=NOW)
            session.commit()
        finally:
            session.close()
        assert rows() == before
    assert _one(pg, "SELECT status FROM user_key_components WHERE id = :c", c=comp_id) == "retired"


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
    db.add(m.KeyWrapReport(wrap_id=wrap.id, vault_id=vault.id, reporter_id=ada.id, wrap_sha256="0" * 64,
                           state="recorded"))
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


def _kinds(db):
    """What the rows of tests/test_pq_wraps_schema.py name, and another vault's team component."""
    ada = _person(db)
    comp = _component(db, ada)
    vault, other = _vault(db, ada), _vault(db, ada)
    return SimpleNamespace(ada=ada, bob=_person(db, "bob"), comp=comp, vault=vault, other=other,
                           team=_team(db, vault), other_team=_team(db, other), link=uuid.uuid4())


def _kind_row(db, w, values):
    row = dict(kind="direct", subject_type="vault", subject_id=w.vault.id, vault_id=w.vault.id, recipient_type="user",
               recipient_id=w.ada.id, recipient_user_component_id=w.comp.id, epoch=1, wrap_suite_id=0x0204,
               blob=BLOB)
    row.update(values)
    db.add(m.KeyWrap(**row))
    db.flush()


@pytest.mark.parametrize("name", sorted(kinds.PLACES))
def test_a_wrap_is_stored_once_in_its_place_and_another_suite_or_epoch_is_another_row(pg, name):
    """For each kind: the same place twice is refused by its side's unique key, though the other side's component
    column is empty in both (no NULLS NOT DISTINCT is needed); another suite, or another epoch (a link token has
    only epoch 0), is another row. Mutations: either key gone, or the epoch taken out of it: caught."""
    db = pg.factory()
    w = _kinds(db)
    values, side = kinds.PLACES[name]
    row = values(w)
    _kind_row(db, w, row)
    db.commit()
    with pytest.raises(IntegrityError, match=f"uq_key_wrap_place_{side}"):
        _kind_row(db, w, row)
    db.rollback()
    _kind_row(db, w, {**row, "wrap_suite_id": row.get("wrap_suite_id", 0x0204) + 0x100})
    if name != "linktoken":
        _kind_row(db, w, {**row, "epoch": 2})
    db.commit()
    assert _count(pg, "key_wraps") == (2 if name == "linktoken" else 3)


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
        "fk_key_wrap_team_component_state"),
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
        _wrap(db, vault, user_component=comp, kind="linktoken", subject_type="file-link", subject_id=uuid.uuid4(),
              epoch=0, link_token_sha256=value)
        db.commit()
        return
    with pytest.raises(IntegrityError, match="ck_key_wrap_link_token_hex"):
        _wrap(db, vault, user_component=comp, kind="linktoken", subject_type="file-link", subject_id=uuid.uuid4(),
              epoch=0, link_token_sha256=value)
    db.rollback()


# --------------------------------------------------------------------------- the start on an earlier release's tables

# The columns of the former unique key of a wrap's place, over both component columns.
_FORMER_PLACE = ("kind, subject_type, subject_id, recipient_type, recipient_id, recipient_user_component_id, "
                 "recipient_team_component_id, epoch, wrap_suite_id")
_OLDER = (
    "ALTER TABLE vaults DROP COLUMN pq_state, DROP COLUMN v3_only_epoch, DROP COLUMN retirement_epoch, "
    "DROP COLUMN v2_removed_at",
    # As an earlier build of this release made the reports' table: no vault, a foreign key to the wrap alone.
    "ALTER TABLE key_wrap_reports DROP COLUMN reporter_key_row_activation, "
    "DROP CONSTRAINT fk_key_wrap_report_wrap_vault, DROP COLUMN vault_id, "
    "ADD CONSTRAINT key_wrap_reports_wrap_id_fkey FOREIGN KEY (wrap_id) REFERENCES key_wraps (id) ON DELETE CASCADE",
    "ALTER TABLE vault_member_keys DROP CONSTRAINT ck_vault_member_key_v2_pair, "
    "DROP CONSTRAINT ck_vault_member_key_v2_label, DROP COLUMN retired_at, "
    "DROP COLUMN activation_count, ALTER COLUMN encrypted_dek SET NOT NULL, "
    "ALTER COLUMN ephemeral_public_key SET NOT NULL",
    "ALTER TABLE vault_member_index_keys DROP CONSTRAINT ck_vault_member_index_key_v2_pair, "
    "DROP CONSTRAINT ck_vault_member_index_key_v2_label, DROP COLUMN retired_at, "
    "ALTER COLUMN encrypted_index_key SET NOT NULL, ALTER COLUMN ephemeral_public_key SET NOT NULL",
    # As an earlier build of this release made the wraps: no check of their kind or recipient, no status of their
    # components, one unique key over both component columns with nulls not distinct, a team component's own
    # cascading foreign key, and the five columns that name an account or a component without an index.
    "ALTER TABLE key_wraps DROP CONSTRAINT ck_key_wrap_subject, DROP CONSTRAINT ck_key_wrap_epoch_zero, "
    "DROP CONSTRAINT ck_key_wrap_team_kind, DROP CONSTRAINT ck_key_wrap_team_component, "
    "DROP CONSTRAINT fk_key_wrap_user_component_owner, DROP CONSTRAINT fk_key_wrap_user_component_state, "
    "DROP CONSTRAINT fk_key_wrap_team_component_state, DROP CONSTRAINT uq_key_wrap_place_user, "
    "DROP CONSTRAINT uq_key_wrap_place_team, DROP COLUMN recipient_user_component_state, "
    "DROP COLUMN recipient_team_component_state, "
    f"ADD CONSTRAINT uq_key_wrap UNIQUE NULLS NOT DISTINCT ({_FORMER_PLACE}), "
    "ADD CONSTRAINT key_wraps_recipient_team_component_id_fkey FOREIGN KEY (recipient_team_component_id) "
    "REFERENCES vault_team_key_components (id) ON DELETE CASCADE",
    "ALTER TABLE vault_team_key_components DROP CONSTRAINT uq_vault_team_key_component_state",
    # As an earlier build made the suite columns (smallints, checked only to be positive), a component's retirement
    # (no time) and generation (unchecked), a wrap (no hash, no check of its subject type, of a link's subject or of
    # a team's vault, no unique key with its vault, no kept rows, a link token only kept at epoch 0), a report (one
    # per wrap and reporter whatever its state) and the envelope's wait (the first fetch per client, the choice alone
    # per person).
    "ALTER TABLE vault_team_key_components DROP CONSTRAINT ck_vault_team_key_component_suite_range, "
    "DROP CONSTRAINT ck_vault_team_key_component_retired, DROP COLUMN retired_at, "
    "DROP CONSTRAINT ck_vault_team_key_component_generation, ALTER COLUMN key_suite_id TYPE SMALLINT, "
    "ADD CONSTRAINT ck_vault_team_key_component_suite CHECK (key_suite_id > 0)",
    "ALTER TABLE user_key_components DROP CONSTRAINT ck_user_key_component_suite_range, "
    "DROP CONSTRAINT ck_user_key_component_retired, DROP COLUMN retired_at, "
    "ALTER COLUMN key_suite_id TYPE SMALLINT, ADD CONSTRAINT ck_user_key_component_suite CHECK (key_suite_id > 0)",
    "ALTER TABLE user_key_generations DROP CONSTRAINT ck_user_key_generation_suite_range, "
    "ALTER COLUMN key_suite_id TYPE SMALLINT, ADD CONSTRAINT ck_user_key_generation_suite CHECK (key_suite_id > 0)",
    "ALTER TABLE key_wraps DROP CONSTRAINT ck_key_wrap_suite_range, DROP CONSTRAINT ck_key_wrap_subject_type, "
    "DROP CONSTRAINT uq_key_wrap_vault, DROP COLUMN blob_sha256, ALTER COLUMN wrap_suite_id TYPE SMALLINT, "
    "DROP CONSTRAINT ck_key_wrap_link_subject, DROP CONSTRAINT ck_key_wrap_team_vault, DROP COLUMN kept_at, "
    "ADD CONSTRAINT ck_key_wrap_link_epoch CHECK (kind <> 'linktoken' OR epoch = 0)",
    "DROP INDEX uq_key_wrap_report_standing, idx_key_wrap_report_wrap",
    "ALTER TABLE key_wrap_reports ADD CONSTRAINT uq_key_wrap_report UNIQUE (wrap_id, reporter_id)",
    "ALTER TABLE zk_envelope_fetches ADD COLUMN first_fetch_at TIMESTAMP WITHOUT TIME ZONE NOT NULL",
    "ALTER TABLE zk_web_only_choices DROP COLUMN first_fetch_at",
    "ALTER TABLE zk_web_only_choices RENAME COLUMN web_only_chosen_at TO chosen_at",
    "ALTER TABLE zk_web_only_choices ALTER COLUMN chosen_at SET NOT NULL",
    "DROP INDEX idx_key_wrap_created_by, idx_key_wrap_verified_by, idx_key_wrap_report_closed_by, "
    "idx_vault_team_key_component_created_by, idx_zk_account_challenge_component",
    # As an earlier build of this release made a person's keys: unique on the key itself.
    "ALTER TABLE user_key_components DROP CONSTRAINT uq_user_key_component_fingerprint, "
    "DROP CONSTRAINT uq_user_key_component_owner, DROP CONSTRAINT uq_user_key_component_state, "
    "ADD CONSTRAINT uq_user_key_component_public_key UNIQUE (user_id, key_suite_id, public_key)",
)
# As the build before this one made the tables (the models of the last commit before these keys): a wrap's place
# unique over both component columns with nulls not distinct, a team component tied to its vault by a key of its
# own and cascading to its rows, and no status of either component.
_PREVIOUS = (
    "ALTER TABLE key_wraps DROP CONSTRAINT fk_key_wrap_user_component_state, "
    "DROP CONSTRAINT fk_key_wrap_team_component_state, DROP CONSTRAINT uq_key_wrap_place_user, "
    "DROP CONSTRAINT uq_key_wrap_place_team, DROP COLUMN recipient_user_component_state, "
    "DROP COLUMN recipient_team_component_state, "
    f"ADD CONSTRAINT uq_key_wrap UNIQUE NULLS NOT DISTINCT ({_FORMER_PLACE}), "
    "ADD CONSTRAINT key_wraps_recipient_team_component_id_fkey FOREIGN KEY (recipient_team_component_id) "
    "REFERENCES vault_team_key_components (id) ON DELETE CASCADE",
    "ALTER TABLE user_key_components DROP CONSTRAINT uq_user_key_component_state",
    "ALTER TABLE vault_team_key_components DROP CONSTRAINT uq_vault_team_key_component_state, "
    "ADD CONSTRAINT uq_vault_team_key_component_vault UNIQUE (id, vault_id)",
    "ALTER TABLE key_wraps ADD CONSTRAINT fk_key_wrap_team_component_vault "
    "FOREIGN KEY (recipient_team_component_id, recipient_id) REFERENCES vault_team_key_components (id, vault_id) "
    "ON DELETE CASCADE",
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
        "uq_user_key_component_fingerprint", "uq_user_key_component_generation", "uq_user_key_component_owner",
        "uq_user_key_component_state"]
    assert _names(pg, "conrelid = 'key_wraps'::regclass AND contype = 'u'") == [
        "uq_key_wrap_place_team", "uq_key_wrap_place_user", "uq_key_wrap_vault"]
    assert set(_names(pg, "conrelid = 'key_wraps'::regclass AND contype IN ('c', 'f')")) == {
        "ck_key_wrap_epoch", "ck_key_wrap_kind", "ck_key_wrap_epoch_zero", "ck_key_wrap_link_token",
        "ck_key_wrap_link_token_hex", "ck_key_wrap_one_component", "ck_key_wrap_recipient_type",
        "ck_key_wrap_subject", "ck_key_wrap_subject_type", "ck_key_wrap_suite_range", "ck_key_wrap_team_component",
        "ck_key_wrap_team_kind", "ck_key_wrap_link_subject", "ck_key_wrap_team_vault", "ck_key_wrap_kept_kind",
        "fk_key_wrap_team_component_state", "fk_key_wrap_user_component_owner", "fk_key_wrap_user_component_state",
        "key_wraps_created_by_fkey", "key_wraps_recipient_user_component_id_fkey", "key_wraps_vault_id_fkey",
        "key_wraps_verified_by_fkey"}
    db = pg.factory()
    (row,) = db.query(m.VaultMemberKey).all()
    assert (row.wrapped_dek, row.ephemeral_public_key, row.retired_at, row.activation_count) == (
        "wrapped", "eph", None, 1), "a row written before counts as activated once"
    row.encrypted_dek = None
    with pytest.raises(IntegrityError, match="ck_vault_member_key_v2_label"):
        db.commit()                         # no wrap under a version-2 label (the column's default)
    db.rollback()
    row.encrypted_dek, row.wrapping_algorithm = None, "NO-V2-WRAP-DIRECT"
    with pytest.raises(IntegrityError, match="ck_vault_member_key_v2_pair"):
        db.commit()
    db.rollback()
    row.encrypted_dek, row.ephemeral_public_key, row.retired_at = None, None, NOW
    row.wrapping_algorithm = "NO-V2-WRAP-DIRECT"
    db.commit()


_SHAPE = {
    "columns": "SELECT column_name, data_type, character_maximum_length, is_nullable, column_default, "
               "is_generated, generation_expression "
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
              "user_key_generations", "key_wraps", "vault_team_key_components", "zk_account_challenges",
              "zk_envelope_fetches", "zk_web_only_choices")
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


def test_the_start_gives_the_keys_the_build_before_made_their_new_names_and_shape(pg, server):
    """On tables as the build before this one made them, with a person's and a team's wrap in them: the start adds
    the status columns and the new keys under new names, drops the former ones by theirs, and the touched tables end
    as a new database's, the rows kept, each naming its component active. No constraint keeps its name with another
    definition. Mutations: a former key not dropped, a new key added under a former name, or a key added in other
    words than the models': caught."""
    tables = ("key_wraps", "user_key_components", "vault_team_key_components", "key_wrap_reports")
    _started(pg.engine)
    fresh = _shape(pg.engine, tables)
    name = "pqw_" + secrets.token_hex(6)
    with server.admin.connect() as c:
        c.execute(text(f"CREATE DATABASE {name} TEMPLATE {_TEMPLATE}"))
    previous = create_engine(server.url.format(name))
    try:
        with previous.begin() as c:
            for statement in _PREVIOUS:
                c.execute(text(statement))
        before = {r[0]: r[1] for t in tables for r in _shape(previous, (t,))[(t, "constraints")]}
        db = sessionmaker(bind=previous)()
        ada = _person(db)
        vault = _vault(db, ada)
        comp, team = _component(db, ada), _team(db, vault)
        db.commit()
        ids = {"v": vault.id, "a": ada.id, "c": comp.id, "t": team.id, "b": BLOB}
        db.close()
        with previous.begin() as c:     # the models now read two columns these tables do not have yet
            c.execute(text("INSERT INTO key_wraps (id, kind, subject_type, subject_id, vault_id, recipient_type, "
                           "recipient_id, recipient_user_component_id, epoch, wrap_suite_id, blob, created_at) "
                           "VALUES (gen_random_uuid(), 'direct', 'vault', :v, :v, 'user', :a, :c, 1, 516, :b, now())"),
                      ids)
            c.execute(text("INSERT INTO key_wraps (id, kind, subject_type, subject_id, vault_id, recipient_type, "
                           "recipient_id, recipient_team_component_id, epoch, wrap_suite_id, blob, created_at) "
                           "VALUES (gen_random_uuid(), 'team', 'vault', :v, :v, 'team', :v, :t, 1, 531, :b, now())"),
                      ids)
        _started(previous)
        after = {r[0]: r[1] for t in tables for r in _shape(previous, (t,))[(t, "constraints")]}
        assert _shape(previous, tables) == fresh
        assert [n for n in set(before) & set(after) if before[n] != after[n]] == [], "a name kept for a new key"
        assert set(before) - set(after) == {"uq_key_wrap", "key_wraps_recipient_team_component_id_fkey",
                                            "fk_key_wrap_team_component_vault", "uq_vault_team_key_component_vault"}
        assert set(after) - set(before) == {"uq_key_wrap_place_user", "uq_key_wrap_place_team",
                                            "uq_user_key_component_state", "uq_vault_team_key_component_state",
                                            "fk_key_wrap_user_component_state", "fk_key_wrap_team_component_state"}
        with previous.connect() as c:
            assert sorted(tuple(r) for r in c.execute(text(
                "SELECT recipient_type, recipient_user_component_state, recipient_team_component_state "
                "FROM key_wraps ORDER BY recipient_type"))) == [("team", None, "active"), ("user", "active", None)]
        _started(previous)
        assert _shape(previous, tables) == fresh
    finally:
        previous.dispose()
        with server.admin.connect() as c:
            c.execute(text(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))


# --------------------------------------------------------------------------- a component's status in its rows' keys

def test_a_wrap_is_sealed_only_to_an_active_component_and_a_kept_row_to_a_retired_one(pg):
    """A row sealed to a waiting component is refused; activating the component, a reset that deletes its rows
    first, and the kept last row sealed to a retired component all go through, and the kept row stays through its
    component's retirement. A reset that would leave a row sealed to the component it retires is refused. Erasure
    takes every row. Mutation: the status foreign key gone: caught."""
    db = pg.factory()
    ada = _person(db)
    vault = _vault(db, _person(db, "bob"))
    waiting = _component(db, ada, status="pending-pop")
    db.commit()
    with pytest.raises(IntegrityError, match="fk_key_wrap_user_component_state"):
        _wrap(db, vault, user_component=waiting)
    db.rollback()
    waiting.status = "active"                       # its activation
    db.commit()
    wrap = _wrap(db, vault, user_component=waiting)
    kept = _wrap(db, vault, user_component=waiting, epoch=2, kept_at=NOW)
    db.commit()
    waiting.status, waiting.retired_at = "retired", NOW
    with pytest.raises(IntegrityError, match="fk_key_wrap_user_component_state"):
        db.commit()
    db.rollback()
    db.delete(wrap)                                 # the reset deletes the rows first, or keeps them
    db.flush()
    waiting.status, waiting.retired_at = "retired", NOW
    db.commit()
    assert _count(pg, "key_wraps", "id = :k AND recipient_user_component_state IS NULL", k=kept.id) == 1
    _wrap(db, vault, user_component=waiting, epoch=3, kept_at=NOW)
    db.commit()
    newer = _component(db, ada, generation=2)
    _wrap(db, vault, user_component=newer, epoch=4)
    db.commit()
    db.delete(db.get(m.User, ada.id))
    db.commit()
    assert _count(pg, "key_wraps") == 0 and _count(pg, "user_key_components") == 0


def test_a_back_fill_that_read_the_component_before_a_reset_cannot_store_its_row_after(pg):
    """A back-fill reads the component active; a reset retires it and commits; the back-fill's row sealed to it is
    then refused, not stored beside a retired key. Mutation: the status foreign key gone: caught."""
    db, reset = pg.factory(), pg.factory()
    ada = _person(db)
    vault = _vault(db, ada)
    comp = _component(db, ada)
    db.commit()
    assert db.get(m.UserKeyComponent, comp.id).status == "active"      # what the back-fill read
    other = reset.get(m.UserKeyComponent, comp.id)
    other.status, other.retired_at = "retired", NOW
    reset.commit()
    with pytest.raises(IntegrityError, match="fk_key_wrap_user_component_state"):
        _wrap(db, vault, user_component=comp)
    db.rollback()
    reset.close()


def test_a_reset_that_starts_while_a_back_fills_row_is_not_committed_waits_and_is_refused(pg):
    """The back-fill's row is written, not committed; a reset retiring the component waits for it (the row's key
    holds the component's row), then is refused once the row commits; run again, deleting the row first, it goes
    through. Mutations: the status foreign key gone (the reset goes through at once, leaving the row): caught."""
    import threading
    db = pg.factory()
    ada = _person(db)
    vault = _vault(db, ada)
    comp = _component(db, ada)
    db.commit()
    ids = {"c": comp.id, "now": NOW}
    _wrap(db, vault, user_component=comp)           # flushed, not committed
    outcome = {}

    def run_reset():
        try:
            with pg.engine.begin() as c:
                outcome["pid"] = c.execute(text("SELECT pg_backend_pid()")).scalar()
                c.execute(text("SET LOCAL lock_timeout = '20s'"))
                c.execute(text("UPDATE user_key_components SET status = 'retired', retired_at = :now WHERE id = :c"),
                          ids)
            outcome["done"] = True
        except Exception as exc:  # noqa: BLE001 -- the refusal is what the test reads
            outcome["error"] = exc
    thread = threading.Thread(target=run_reset)
    thread.start()
    waited = False
    for _ in range(200):
        if "pid" in outcome and _one(pg, "SELECT wait_event_type FROM pg_stat_activity WHERE pid = :p",
                                     p=outcome["pid"]) == "Lock":
            waited = True
            break
        if "done" in outcome or "error" in outcome:
            break
        time.sleep(0.05)
    assert waited, outcome
    db.commit()
    thread.join(30)
    assert "fk_key_wrap_user_component_state" in str(outcome.get("error")), outcome
    assert _one(pg, "SELECT status FROM user_key_components WHERE id = :c", c=comp.id) == "active"
    with pg.engine.begin() as c:
        c.execute(text("DELETE FROM key_wraps WHERE recipient_user_component_id = :c AND kept_at IS NULL"), ids)
        c.execute(text("UPDATE user_key_components SET status = 'retired', retired_at = :now WHERE id = :c"), ids)
    assert _one(pg, "SELECT status FROM user_key_components WHERE id = :c", c=comp.id) == "retired"
    db.close()


def test_a_team_component_with_rows_is_neither_deleted_nor_retired_and_takes_no_row_once_retired(pg):
    """A team component's rows are deleted before it, never by it: deleting or retiring it while a row is sealed to
    it is refused, and a row sealed to a retired one is refused; with its rows gone first it goes, and the vault's
    deletion still takes its components and rows together. Mutations: the team's cascading back, or its status
    foreign key gone: caught."""
    db = pg.factory()
    ada = _person(db)
    vault = _vault(db, ada)
    team = _team(db, vault)
    row = _wrap(db, vault, team_component=team)
    db.commit()
    tid = team.id
    with pytest.raises(IntegrityError, match="fk_key_wrap_team_component_state"):
        with pg.engine.begin() as c:
            c.execute(text("DELETE FROM vault_team_key_components WHERE id = :t"), {"t": tid})
    with pytest.raises(IntegrityError, match="fk_key_wrap_team_component_state"):
        with pg.engine.begin() as c:
            c.execute(text("UPDATE vault_team_key_components SET status = 'retired', retired_at = :n WHERE id = :t"),
                      {"t": tid, "n": NOW})
    assert _count(pg, "key_wraps") == 1
    db.delete(row)
    db.flush()
    team.status, team.retired_at = "retired", NOW
    db.commit()
    with pytest.raises(IntegrityError, match="fk_key_wrap_team_component_state"):
        _wrap(db, vault, team_component=team, epoch=2)
    db.rollback()
    live = _team(db, vault, generation=2)
    _wrap(db, vault, team_component=live, epoch=2)
    db.commit()
    with pg.engine.begin() as c:
        c.execute(text("DELETE FROM vault_team_key_components WHERE id = :t"), {"t": tid})
    vid = vault.id
    db.close()
    with pg.engine.begin() as c:
        c.execute(text("DELETE FROM vaults WHERE id = :v"), {"v": vid})
    assert (_count(pg, "key_wraps"), _count(pg, "vault_team_key_components")) == (0, 0)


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


def test_a_wrap_a_later_release_wrote_stops_this_release_and_ends_with_the_last_wrap(pg, monkeypatch):
    """Written by a later build (run here as 0.44.0), the first wrap writes its own row in its transaction, asking
    for 0.44.0, so 0.43.0 and a later 0.43 refuse to start; the keys' row alone does not stop them; the wraps' row
    ends with the last wrap. Mutation: the wraps' row asking for 0.43.0, or held on the keys: caught."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.44.0")
    db = pg.factory()
    ada = _person(db)
    vault = _vault(db, ada)
    comp = _component(db, ada)
    db.commit()
    with pg.engine.connect() as c:
        dr.check(c, "0.43.0", allow=False)
    wrap = _wrap(db, vault, user_component=comp)
    db.commit()
    assert _row(pg, rbm.PQ_KEY_WRAPS) == "0.44.0"
    with pg.engine.connect() as c:
        for older in ("0.43.0", "0.43.7"):
            with pytest.raises(dr.NewerDataRefusal) as refused:
                dr.check(c, older, allow=False)
            assert f"({rbm.PQ_KEY_WRAPS}): {rbm.texts(rbm.PQ_KEY_WRAPS)[0]}" in str(refused.value)
            assert rbm.PQ_WRAPS not in str(refused.value)
    db.delete(wrap)
    db.commit()
    assert _row(pg, rbm.PQ_KEY_WRAPS) is None


def test_a_build_older_than_the_row_asks_leaves_the_row_and_a_later_one_may_lower_it(pg, monkeypatch):
    """A wrap a later build wrote asks for 0.44.0. An older one (0.43.0), started once with ALLOW_START_ON_NEWER_DATA,
    brings every row in line at its start and leaves that row as it is: without the setting it is refused again. A
    later build whose release reads those wraps lowers the row on purpose. Mutation: write_row writing over a row
    that asks for more than the build: caught."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.44.0")
    db = pg.factory()
    ada = _person(db)
    vault = _vault(db, ada)
    comp = _component(db, ada)
    _wrap(db, vault, user_component=comp)
    db.commit()
    db.close()
    assert _row(pg, rbm.PQ_KEY_WRAPS) == "0.44.0"

    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.43.0")
    with pg.engine.connect() as c:
        assert rbm.PQ_KEY_WRAPS in {r.key for r in dr.check(c, "0.43.0", allow=True)}
    start = pg.factory()
    assert rbm.sync_all(start)[rbm.PQ_KEY_WRAPS] is True
    start.commit()
    start.close()
    assert _row(pg, rbm.PQ_KEY_WRAPS) == "0.44.0"
    with pg.engine.connect() as c:
        with pytest.raises(dr.NewerDataRefusal) as refused:
            dr.check(c, "0.43.0", allow=False)
        assert f"({rbm.PQ_KEY_WRAPS})" in str(refused.value)

    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.44.1")
    monkeypatch.setitem(rbm.BY_KEY, rbm.PQ_KEY_WRAPS,
                        dataclasses.replace(rbm.BY_KEY[rbm.PQ_KEY_WRAPS], introduced="0.43.0"))
    later = pg.factory()
    rbm.sync_all(later)
    later.commit()
    later.close()
    assert _row(pg, rbm.PQ_KEY_WRAPS) == "0.43.0"
    with pg.engine.connect() as c:
        dr.check(c, "0.43.0", allow=False)


# --------------------------------------------------------------------------- the last shape before the tables ship

def test_a_wraps_hash_cannot_disagree_with_its_blob_on_postgresql(pg):
    """The hash is a stored generated column: PostgreSQL works it out from the decoded blob, follows a new blob, and
    refuses any value written for it, by an insert or an update; a blob that is not base64 is refused. Mutation: an
    ordinary column (the mismatching hash is stored): caught."""
    from sqlalchemy.exc import DataError, ProgrammingError
    db = pg.factory()
    ada = _person(db)
    vault, comp = _vault(db, ada), _component(db, ada)
    wrap = _wrap(db, vault, user_component=comp, blob=base64.b64encode(b"a wrap").decode())
    db.commit()
    ids = {"i": wrap.id, "v": vault.id, "u": ada.id, "c": comp.id}
    assert _one(pg, "SELECT blob_sha256 FROM key_wraps WHERE id = :i", **ids) == hashlib.sha256(b"a wrap").hexdigest()
    with pg.engine.begin() as c:
        c.execute(text("UPDATE key_wraps SET blob = :b WHERE id = :i"),
                  {**ids, "b": base64.b64encode(b"written again").decode()})
    assert _one(pg, "SELECT blob_sha256 FROM key_wraps WHERE id = :i", **ids) == hashlib.sha256(
        b"written again").hexdigest()
    with pytest.raises(ProgrammingError, match="blob_sha256"):
        with pg.engine.begin() as c:
            c.execute(text("UPDATE key_wraps SET blob_sha256 = :h WHERE id = :i"), {**ids, "h": "0" * 64})
    with pytest.raises(ProgrammingError, match="blob_sha256"):
        with pg.engine.begin() as c:
            c.execute(text("INSERT INTO key_wraps (id, kind, subject_type, subject_id, vault_id, recipient_type, "
                           "recipient_id, recipient_user_component_id, epoch, wrap_suite_id, blob, blob_sha256, "
                           "created_at) VALUES (gen_random_uuid(), 'direct', 'vault', :v, :v, 'user', :u, :c, 5, "
                           "516, :b, :h, now())"), {**ids, "b": BLOB, "h": hashlib.sha256(b"x").hexdigest()})
    with pytest.raises(DataError):
        _wrap(db, vault, user_component=comp, epoch=2, blob="not base64!")
    db.rollback()
    assert _one(pg, "SELECT count(*) FROM key_wraps WHERE blob_sha256 <> encode(sha256(decode(blob, 'base64')), "
                    "'hex')") == 0


def test_a_suite_id_above_a_smallint_is_kept_and_the_two_ends_are_refused_on_postgresql(pg):
    """0x8001 is more than a smallint holds: each of the four columns keeps it; 0xffff and 0 are refused by the
    range checks. Mutation: a column back to a smallint: caught (out of range)."""
    db = pg.factory()
    ada = _person(db)
    vault = _vault(db, ada)
    team = _team(db, vault)
    db.add(m.UserKeyComponent(user_id=ada.id, key_suite_id=0x8001, generation=1, public_key="k",
                              fingerprint="a" * 96, status="active"))
    db.add(m.UserKeyGeneration(user_id=ada.id, key_suite_id=0x8001, last_generation=1))
    db.add(m.VaultTeamKeyComponent(vault_id=vault.id, team_generation=1, role="wrap", key_suite_id=0x8001,
                                   public_key="t", fingerprint="b" * 96, status="active"))
    _wrap(db, vault, team_component=team, wrap_suite_id=0x8001)
    db.commit()
    assert [_one(pg, f"SELECT max({c}) FROM {t}") for t, c in (
        ("user_key_components", "key_suite_id"), ("user_key_generations", "key_suite_id"),
        ("vault_team_key_components", "key_suite_id"), ("key_wraps", "wrap_suite_id"))] == [0x8001] * 4
    for suite in (0, 0xffff):
        with pytest.raises(IntegrityError, match="ck_key_wrap_suite_range"):
            _wrap(db, vault, team_component=team, epoch=2, wrap_suite_id=suite)
        db.rollback()


def test_a_report_names_its_wraps_own_vault_on_postgresql(pg):
    """A report of a wrap that names another vault is refused by the composite foreign key; the report goes when its
    wrap goes. Mutation: the composite key gone (the vault alone): caught."""
    db = pg.factory()
    ada = _person(db)
    vault, other = _vault(db, ada), _vault(db, ada)
    wrap = _wrap(db, vault, team_component=_team(db, vault))
    db.commit()
    db.add(m.KeyWrapReport(wrap_id=wrap.id, vault_id=other.id, reporter_id=ada.id, wrap_sha256="0" * 64,
                           state="open"))
    with pytest.raises(IntegrityError, match="fk_key_wrap_report_wrap_vault"):
        db.commit()
    db.rollback()
    db.add(m.KeyWrapReport(wrap_id=wrap.id, vault_id=vault.id, reporter_id=ada.id, wrap_sha256="0" * 64,
                           state="open"))
    db.commit()
    with pg.engine.begin() as c:
        c.execute(text("DELETE FROM key_wraps WHERE id = :i"), {"i": wrap.id})
    assert _count(pg, "key_wrap_reports") == 0


def test_a_closed_report_stays_beside_a_new_one_on_postgresql(pg):
    """A reporter whose report a managing operator closed reports the row's new bytes: both are kept. A second open
    or recorded report of the same reporter on the same row is refused by the partial unique index. Mutation: the
    unique index over every state, or gone: caught."""
    db = pg.factory()
    ada = _person(db)
    vault = _vault(db, ada)
    wrap = _wrap(db, vault, team_component=_team(db, vault))

    def report(state, sha):
        db.add(m.KeyWrapReport(wrap_id=wrap.id, vault_id=vault.id, reporter_id=ada.id, wrap_sha256=sha, state=state,
                               closed_at=NOW if state == "closed" else None))
        db.flush()

    report("closed", "0" * 64)
    report("open", "1" * 64)
    db.commit()
    for state in ("open", "recorded"):
        with pytest.raises(IntegrityError, match="uq_key_wrap_report_standing"):
            report(state, "2" * 64)
        db.rollback()
    report("closed", "2" * 64)
    db.commit()
    assert _count(pg, "key_wrap_reports", "state = 'closed'") == 2
    assert _count(pg, "key_wrap_reports", "state = 'open'") == 1


def _plan(pg, sql, **params) -> str:
    with pg.engine.begin() as c:
        c.execute(text("SET LOCAL enable_seqscan = off"))
        c.execute(text("ANALYZE key_wrap_reports"))
        return "\n".join(r[0] for r in c.execute(text("EXPLAIN " + sql), params))


def test_the_limits_count_open_and_recorded_reports_through_the_partial_indexes(pg):
    """Per vault, per person and overall, the count of open or recorded reports reads one of the two partial
    indexes, never the closed reports (seq scans off, so the plan shows what can answer it): per person, the unique
    index of one open or recorded report per reporter and wrap. Mutation: either partial index gone: caught."""
    db = pg.factory()
    ada, bob = _person(db), _person(db, "bob")
    vault = _vault(db, ada)
    wrap = _wrap(db, vault, team_component=_team(db, vault))
    db.add(m.KeyWrapReport(wrap_id=wrap.id, vault_id=vault.id, reporter_id=ada.id, wrap_sha256="0" * 64,
                           state="open"))
    db.add(m.KeyWrapReport(wrap_id=wrap.id, vault_id=vault.id, reporter_id=bob.id, wrap_sha256="0" * 64,
                           state="closed"))
    db.commit()
    counted = "state IN ('open', 'recorded')"
    by_vault = _plan(pg, f"SELECT count(*) FROM key_wrap_reports WHERE vault_id = :v AND {counted}", v=vault.id)
    by_person = _plan(pg, f"SELECT count(*) FROM key_wrap_reports WHERE reporter_id = :u AND {counted}", u=ada.id)
    overall = _plan(pg, f"SELECT count(*) FROM key_wrap_reports WHERE {counted}")
    assert "idx_key_wrap_report_vault_counted" in by_vault, by_vault
    assert "uq_key_wrap_report_standing" in by_person, by_person
    assert "_counted" in overall or "uq_key_wrap_report_standing" in overall, overall
    assert _count(pg, "key_wrap_reports", counted) == 1


def test_the_start_keeps_each_persons_first_fetch_from_an_earlier_builds_tables(pg):
    """On the tables as an earlier build made them (a first fetch per client; one row per person only for the
    web-only choice), the start keeps each person's earliest recorded fetch in their row, before the clients' column
    goes: ada's fetch before her choice, bob's with no choice. A second start changes nothing. Mutations: the
    rename, the earliest fetch or the person with no choice dropped: caught."""
    from datetime import timedelta
    db = pg.factory()
    ada, bob = _person(db), _person(db, "bob")
    db.commit()
    ids = {"a": ada.id, "b": bob.id, "early": NOW - timedelta(days=3), "late": NOW - timedelta(days=1), "t": NOW}
    db.close()
    with pg.engine.begin() as c:
        for statement in _OLDER:
            c.execute(text(statement))
        c.execute(text("INSERT INTO zk_web_only_choices (user_id, chosen_at) VALUES (:a, :t)"), ids)
        for who, ref, at in (("a", "t1", "early"), ("a", "t2", "t"), ("b", "t1", "late")):
            c.execute(text("INSERT INTO zk_envelope_fetches (id, user_id, client_kind, client_ref, first_fetch_at, "
                           f"last_fetch_at, last_listed_v2) VALUES (gen_random_uuid(), :{who}, 'token', '{ref}', "
                           f":{at}, :t, true)"), ids)
    _started(pg.engine)
    _started(pg.engine)
    with pg.engine.connect() as c:
        rows = dict((r[0], r[1:]) for r in c.execute(text(
            "SELECT user_id, first_fetch_at, web_only_chosen_at FROM zk_web_only_choices")))
    assert rows == {ids["a"]: (ids["early"], NOW), ids["b"]: (ids["late"], None)}
    assert _count(pg, "information_schema.columns", "table_name = 'zk_envelope_fetches' "
                  "AND column_name = 'first_fetch_at'") == 0
    assert _count(pg, "zk_envelope_fetches") == 3


def _left_of(pg, ids) -> dict:
    """Every row of the new tables, and of the two member tables, with a column of type uuid equal to one of
    ``ids``: table -> count."""
    tables = kinds.NEW_TABLES + ("vault_member_keys", "vault_member_index_keys")
    found = {}
    with pg.engine.connect() as c:
        for table in tables:
            columns = [r[0] for r in c.execute(text(
                "SELECT column_name FROM information_schema.columns WHERE table_name = :t AND data_type = 'uuid'"),
                {"t": table})]
            where = " OR ".join(f"{col} = ANY(CAST(:ids AS uuid[]))" for col in columns)
            n = c.execute(text(f"SELECT count(*) FROM {table} WHERE {where}"), {"ids": [str(i) for i in ids]}).scalar()
            if n:
                found[table] = n
    return found


def _a_person_and_a_vault_with_everything(db):
    """Ada with an active and a retired component, key numbers, a challenge, fetch records and her wait; bob's vault
    with an active and a retired team component, two team wraps sealed to the active one, a wrap sealed to ada, a
    kept wrap sealed to her retired component, reports by both, and member rows (one with no version-2 wrap)."""
    ada, bob = _person(db), _person(db, "bob")
    vault, other = _vault(db, bob), _vault(db, bob)
    active, retired = _component(db, ada, generation=2), _component(db, ada, status="retired", generation=1)
    team, old_team = _team(db, vault, created_by=ada.id, generation=2), _team(db, vault, generation=1,
                                                                             status="retired")
    team_wrap = _wrap(db, vault, team_component=team, created_by=ada.id, verified_by=ada.id, verified_at=NOW)
    _wrap(db, vault, team_component=team, epoch=2)      # a retired team component keeps no row
    to_ada = _wrap(db, vault, user_component=active, epoch=3)
    kept = _wrap(db, vault, user_component=retired, epoch=1, kept_at=NOW)
    in_other = _wrap(db, other, user_component=active, epoch=1)
    db.add(m.UserKeyGeneration(user_id=ada.id, key_suite_id=HYBRID, last_generation=2))
    db.add(m.ZkAccountChallenge(user_id=ada.id, op=7, component_id=active.id, challenge_sealed="c",
                                server_private_key_sealed="k", nonce="n", expires_at=NOW))
    db.add(m.ZkEnvelopeFetch(user_id=ada.id, client_kind="token", client_ref="t1", client_name="curl"))
    db.add(m.ZkWebOnlyChoice(user_id=ada.id, first_fetch_at=NOW))
    for wrap, who, state in ((team_wrap, ada, "open"), (to_ada, ada, "recorded"), (kept, ada, "closed"),
                             (team_wrap, bob, "closed"), (in_other, ada, "open")):
        db.add(m.KeyWrapReport(wrap_id=wrap.id, vault_id=wrap.vault_id, reporter_id=who.id, wrap_sha256="0" * 64,
                               state=state, closed_by=ada.id if who is bob else None))
    db.add(m.VaultMemberKey(vault_id=vault.id, user_id=ada.id, key_version=1, wrapped_dek="w",
                            ephemeral_public_key="e", wrapping_algorithm="ECDH-P384-AES-GCM-DIRECT-V2"))
    db.add(m.VaultMemberKey(vault_id=vault.id, user_id=ada.id, key_version=2, wrapped_dek=None,
                            ephemeral_public_key=None, wrapping_algorithm="NO-V2-WRAP-DIRECT", retired_at=NOW))
    db.commit()
    return SimpleNamespace(ada=ada.id, bob=bob.id, vault=vault.id, other=other.id, components=(active.id, retired.id),
                           teams=(team.id, old_team.id), wraps=(team_wrap.id, to_ada.id, kept.id, in_other.id))


def test_erasing_a_person_leaves_nothing_of_theirs_in_the_new_tables(pg):
    """The account deleted as an erase deletes it (the ORM's delete of the user, the database's cascades): no row of
    the new tables or the member tables names the person, one of their components, or a wrap sealed to them; bob's
    vault keeps its team keys and team wraps, and his closed report stays with its closer cleared. Mutations: a
    cascade on the person or on a component turned into SET NULL or none: caught."""
    db = pg.factory()
    w = _a_person_and_a_vault_with_everything(db)
    db.delete(db.get(m.User, w.ada))
    db.commit()
    db.close()
    assert _left_of(pg, (w.ada,) + w.components + w.wraps[1:]) == {}
    assert _count(pg, "vault_team_key_components") == 2 and _count(pg, "key_wraps") == 2
    with pg.engine.connect() as c:
        assert c.execute(text("SELECT reporter_id, closed_by, state FROM key_wrap_reports")).all() == [
            (w.bob, None, "closed")]


def test_deleting_a_vault_leaves_nothing_of_it_in_the_new_tables(pg):
    """The vault deleted through the ORM, as the vault's deletion does: no row of the new tables or the member tables
    names it, its team components or its wraps (the kept one too, and every report on them); the person keeps their
    components and their wrap and report in another vault. Mutation: a cascade on the vault turned into none:
    caught."""
    db = pg.factory()
    w = _a_person_and_a_vault_with_everything(db)
    db.delete(db.get(m.Vault, w.vault))
    db.commit()
    db.close()
    assert _left_of(pg, (w.vault,) + w.teams + w.wraps[:3]) == {}
    assert _count(pg, "user_key_components") == 2
    assert _count(pg, "key_wraps", "id = :i", i=w.wraps[3]) == 1
    assert _count(pg, "key_wrap_reports") == 1


# --------------------------------------------------------------------------- a failure report under the vault lock

@pytest.mark.parametrize("change, kind, expected", standing.MEANWHILE, ids=[c[0] for c in standing.MEANWHILE])
def test_a_report_is_judged_on_the_rows_as_they_are_under_the_vault_lock(pg, change, kind, expected):
    """tests/test_key_wrap_report_stands.py, on PostgreSQL: a row another transaction changed after the request read
    it, the report closed or deleted meanwhile, judged as a new session judges them. Mutations: a row read without
    populate_existing, or the report not read again: caught."""
    standing.answer_under_the_lock_is_the_databases(pg.factory, change, kind, expected)


@pytest.mark.parametrize("what", ["key row", "report"])
def test_a_report_is_judged_on_the_requests_own_unflushed_change_and_the_change_is_kept(pg, what):
    """Mutation: no flush before the rows are read again (the answer is True, and the commit writes the old row
    back): caught."""
    standing.own_unflushed_change_is_judged_and_kept(pg.factory, what)
