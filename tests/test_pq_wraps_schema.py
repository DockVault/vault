"""The records of post-quantum key wraps, offline (app/core/models.py, the start's PQ_KEY_WRAPS_DDL).

The new tables exist and are empty: nothing in this release writes a version-3 row yet. What they promise is pinned
here: a person has at most one key in use and one waiting per key type, a wrap is sealed to exactly one component,
is one of the design's kinds and a link wrap names the link's address, and the version-2 wrap columns of the two
member tables take NULL as a pair while every row an earlier release wrote reads as before. The start reaches the
tables an earlier release made with ADD COLUMN, DROP NOT NULL and the two pair checks. tests/test_pq_wraps_pg.py
runs what only PostgreSQL shows: the foreign keys' ON DELETE, NULLS NOT DISTINCT, the address check and the start's
statements on an older table.
"""
import ast
import hashlib
import uuid
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

HYBRID = 0x0102
NOW = datetime(2026, 12, 20, 12, 0, 0)
NEW_TABLES = ("user_key_components", "user_key_generations", "vault_team_key_components", "key_wraps",
              "key_wrap_reports", "zk_account_challenges", "zk_envelope_fetches", "zk_web_only_choices")


@pytest.fixture
def make():
    from _kept_db import kept_database
    with kept_database() as (factory, _engine):
        made = []

        def session():
            made.append(factory())
            return made[-1]
        yield session
        for s in made:
            s.close()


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


def _vault(db, owner, kind="zero_knowledge"):
    vault = m.Vault(id=uuid.uuid4(), name="v", owner_id=owner.id, type=kind)
    db.add(vault)
    db.flush()
    return vault


def _wrap(db, vault, component, **values):
    """A direct wrap of ``vault`` sealed to ``component``; ``values`` change any column."""
    row = dict(kind="direct", subject_type="vault", subject_id=vault.id, vault_id=vault.id, recipient_type="user",
               recipient_id=component.user_id, recipient_user_component_id=component.id, epoch=1,
               wrap_suite_id=0x0204, blob="x")
    row.update(values)
    row = m.KeyWrap(**row)
    db.add(row)
    db.flush()
    return row


# --------------------------------------------------------------------------- the tables

def test_the_new_tables_are_declared_and_nothing_writes_them():
    """Readers ship before writers: no source outside the models constructs a row of the new tables."""
    from pathlib import Path
    for table in NEW_TABLES:
        assert table in m.Base.metadata.tables, table
    classes = ("UserKeyComponent(", "UserKeyGeneration(", "VaultTeamKeyComponent(", "KeyWrap(", "KeyWrapReport(",
               "ZkAccountChallenge(", "ZkEnvelopeFetch(", "ZkWebOnlyChoice(")
    root = Path(__file__).resolve().parent.parent / "app"
    for path in root.rglob("*.py"):
        if path.name == "models.py":
            continue
        source = path.read_text(encoding="utf-8")
        assert not any(f" {c}" in source or f".{c}" in source for c in classes), path


def test_the_foreign_keys_cascade_or_clear_as_the_plan_settles_them():
    want = {
        ("user_key_components", "user_id"): "CASCADE", ("user_key_generations", "user_id"): "CASCADE",
        ("vault_team_key_components", "vault_id"): "CASCADE",
        ("vault_team_key_components", "created_by"): "SET NULL",
        ("key_wraps", "vault_id"): "CASCADE",
        ("key_wraps", "recipient_user_component_id"): "CASCADE",
        ("key_wraps", "recipient_team_component_id"): "CASCADE",
        ("key_wraps", "recipient_id"): "CASCADE",       # with the component, in the two composite keys
        ("key_wraps", "created_by"): "SET NULL", ("key_wraps", "verified_by"): "SET NULL",
        ("key_wrap_reports", "wrap_id"): "CASCADE", ("key_wrap_reports", "reporter_id"): "CASCADE",
        ("key_wrap_reports", "closed_by"): "SET NULL", ("zk_account_challenges", "user_id"): "CASCADE",
        ("zk_account_challenges", "component_id"): "CASCADE", ("zk_envelope_fetches", "user_id"): "CASCADE",
        ("zk_web_only_choices", "user_id"): "CASCADE",
    }
    found = {(t, fk.parent.name): fk.ondelete for t in NEW_TABLES for fk in m.Base.metadata.tables[t].foreign_keys}
    assert found == want


def test_a_person_has_one_key_in_use_and_one_waiting_per_type(make):
    db = make()
    ada = _person(db)
    _component(db, ada, status="active", generation=1)
    _component(db, ada, status="pending-pop", generation=2)
    _component(db, ada, status="retired", generation=3)
    _component(db, ada, status="retired", generation=4)
    db.commit()
    for status, generation in (("active", 5), ("pending-pop", 6)):
        with pytest.raises(IntegrityError):
            _component(db, ada, status=status, generation=generation)
        db.rollback()
    other = m.UserKeyComponent(user_id=ada.id, key_suite_id=HYBRID + 1, generation=1, public_key="k",
                               fingerprint="a" * 96, status="active")
    db.add(other)
    db.commit()     # another key type has its own


def test_a_generation_and_a_public_key_are_given_once_per_person_and_type(make):
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    first = _component(db, ada, status="retired", generation=1, key="same")
    db.commit()
    for values in ({"generation": 1}, {"generation": 2, "key": "same"}):
        with pytest.raises(IntegrityError):
            _component(db, ada, status="retired", **values)
        db.rollback()
    _component(db, bob, status="retired", generation=first.generation, key="same")
    db.commit()


def test_a_persons_key_is_unique_by_its_fingerprint_not_by_the_key_itself(make):
    """The unique key of a person's keys is (user_id, key_suite_id, fingerprint): a second row of the same
    fingerprint is refused whatever its key text (tests/test_pq_wraps_pg.py puts in a key longer than a btree entry).
    The fingerprint is the server's, worked out from the key type and the key, never the page's: the model and the
    design say so. The start adds the new unique key before it drops the old one. Mutations: the key unique on the
    public key again, or the start not reaching an earlier build's table: caught."""
    db = make()
    ada = _person(db)
    first = _component(db, ada, status="retired", generation=1)
    db.commit()
    db.add(m.UserKeyComponent(user_id=ada.id, key_suite_id=HYBRID, generation=2, public_key=first.public_key + " ",
                              fingerprint=first.fingerprint, status="retired"))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()
    uniques = {tuple(c.name for c in u.columns) for u in m.UserKeyComponent.__table__.constraints
               if isinstance(u, m.UniqueConstraint)}
    assert ("user_id", "key_suite_id", "fingerprint") in uniques
    assert not [u for u in uniques if "public_key" in u]
    assert not m.UserKeyComponent.__table__.c.fingerprint.nullable
    said = " ".join((m.UserKeyComponent.__doc__ or "").split())
    assert "never takes it from the page" in said
    design = " ".join((_ROOT / "docs" / "design" / "vault-zk-hybrid-wrap-v3.md").read_text(encoding="utf-8").split())
    section = design.split("### 3.1 `user_key_components`", 1)[1].split("### 3.2", 1)[0]
    assert "on (`user_id`, `key_suite_id`, `fingerprint`)" in section
    assert "never takes it from the page" in section
    joined = "\n".join(api.PQ_KEY_WRAPS_DDL)
    added = joined.index("ADD CONSTRAINT uq_user_key_component_fingerprint\n      UNIQUE (user_id, key_suite_id, "
                         "fingerprint)")
    assert added < joined.index("DROP CONSTRAINT IF EXISTS uq_user_key_component_public_key")


@pytest.mark.parametrize("values", [{"status": "waiting"}, {"generation": 0}, {"key_suite_id": 0}])
def test_a_component_out_of_its_values_is_refused(make, values):
    db = make()
    ada = _person(db)
    row = dict(user_id=ada.id, key_suite_id=HYBRID, generation=1, public_key="k", fingerprint="a" * 96,
               status="active")
    row.update(values)
    db.add(m.UserKeyComponent(**row))
    with pytest.raises(IntegrityError):
        db.commit()


def test_a_component_is_made_with_its_time(make):
    db = make()
    row = _component(db, _person(db))
    assert row.created_at is not None
    assert not m.UserKeyComponent.__table__.c.created_at.nullable


def test_a_wrap_is_sealed_to_exactly_one_component(make):
    db = make()
    ada = _person(db)
    comp = _component(db, ada)
    vault = _vault(db, ada)
    team = m.VaultTeamKeyComponent(vault_id=vault.id, team_generation=1, role="wrap", key_suite_id=HYBRID,
                                   public_key="t", fingerprint="b" * 96, status="active")
    db.add(team)
    db.flush()
    _wrap(db, vault, comp)
    db.commit()
    with pytest.raises(IntegrityError):
        _wrap(db, vault, comp, epoch=2, recipient_team_component_id=team.id)
    db.rollback()
    with pytest.raises(IntegrityError, match="ck_key_wrap_one_component"):     # a team row with both
        _wrap(db, vault, comp, kind="team", recipient_type="team", recipient_id=vault.id, epoch=2,
              recipient_team_component_id=team.id)
    db.rollback()
    with pytest.raises(IntegrityError):
        db.add(m.KeyWrap(kind="direct", subject_type="vault", subject_id=vault.id, vault_id=vault.id,
                         recipient_type="user", recipient_id=ada.id, epoch=3, wrap_suite_id=0x0204, blob="x"))
        db.flush()
    db.rollback()


def test_a_link_wrap_and_only_a_link_wrap_names_the_links_address(make):
    db = make()
    ada = _person(db)
    comp = _component(db, ada)
    vault = _vault(db, ada)
    _wrap(db, vault, comp, kind="linktoken", epoch=0, link_token_sha256="0" * 64)
    db.commit()
    for values in ({"kind": "linktoken", "epoch": 0}, {"kind": "direct", "link_token_sha256": "0" * 64}):
        with pytest.raises(IntegrityError):
            _wrap(db, vault, comp, **values)
        db.rollback()


def test_only_a_direct_or_team_private_key_wrap_is_kept(make):
    """A wrap kept as the last form of its epoch or generation, its component retired, is a direct or team
    private-key wrap (design section 3.3): `kept_at` on any other kind is refused, and it is empty by default."""
    db = make()
    ada = _person(db)
    comp = _component(db, ada, status="retired")
    vault = _vault(db, ada)
    plain = _wrap(db, vault, comp, epoch=1)
    assert plain.kept_at is None
    _wrap(db, vault, comp, epoch=2, kept_at=NOW)
    _wrap(db, vault, comp, kind="teampriv", epoch=2, kept_at=NOW)
    db.commit()
    link = {"kind": "linktoken", "epoch": 0, "link_token_sha256": "0" * 64}
    for values in ({"kind": "team"}, {"kind": "index"}, link):
        with pytest.raises(IntegrityError):
            _wrap(db, vault, comp, kept_at=NOW, **{"epoch": 3, **values})
        db.rollback()


def test_a_challenge_for_a_proof_of_possession_names_its_key_and_the_others_do_not(make):
    db = make()
    ada = _person(db)
    comp = _component(db, ada, status="pending-pop")
    good = [dict(op=7, component_id=comp.id, challenge_sealed="s"), dict(op=8), dict(op=10)]
    bad = [dict(op=7, component_id=comp.id), dict(op=7, challenge_sealed="s"), dict(op=8, component_id=comp.id),
           dict(op=9)]
    for values in good:
        db.add(m.ZkAccountChallenge(user_id=ada.id, server_private_key_sealed="k", nonce="n", expires_at=NOW,
                                    **values))
        db.commit()
    for values in bad:
        db.add(m.ZkAccountChallenge(user_id=ada.id, server_private_key_sealed="k", nonce="n", expires_at=NOW,
                                    **values))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()


# --------------------------------------------------------------------------- the row kinds and the unique keys

def _team_component(db, vault, role="wrap", generation=1):
    row = m.VaultTeamKeyComponent(vault_id=vault.id, team_generation=generation, role=role, key_suite_id=HYBRID,
                                  public_key=uuid.uuid4().hex, fingerprint="b" * 96, status="active")
    db.add(row)
    db.flush()
    return row


def _kinds(db):
    """A person's component, a vault, its team component, another vault and a link's id: what the rows below name."""
    ada = _person(db)
    comp = _component(db, ada)
    vault, other = _vault(db, ada), _vault(db, ada)
    return SimpleNamespace(ada=ada, comp=comp, vault=vault, other=other, team=_team_component(db, vault),
                           link=uuid.uuid4())


def _team_row(w):
    return dict(kind="team", recipient_type="team", recipient_id=w.vault.id, recipient_user_component_id=None,
                recipient_team_component_id=w.team.id)


# Each row the design's kinds allow (section 3.3, and the table of section 5.2).
ALLOWED = {
    "direct": lambda w: {},
    "team": _team_row,
    "teampriv": lambda w: {"kind": "teampriv"},
    "index": lambda w: {"kind": "index"},
    "a link of no vault": lambda w: {"kind": "linktoken", "subject_type": "note-link", "subject_id": w.link,
                                     "vault_id": None, "epoch": 0, "link_token_sha256": "0" * 64},
    "a link that names its vault": lambda w: {"kind": "linktoken", "subject_type": "file-link", "subject_id": w.link,
                                              "epoch": 0, "link_token_sha256": "0" * 64},
}
# Each row refused, with the one check that refuses it: every other check takes it.
REFUSED = {
    "a vault's key with no vault": (lambda w: {"vault_id": None}, "ck_key_wrap_subject"),
    "a vault's key of another vault": (lambda w: {"subject_id": w.other.id}, "ck_key_wrap_subject"),
    "a vault's key with a link as its subject": (lambda w: {"subject_type": "file-link", "subject_id": w.link},
                                                 "ck_key_wrap_subject"),
    "a link token at epoch 1": (lambda w: {"kind": "linktoken", "subject_type": "note-link", "subject_id": w.link,
                                           "vault_id": None, "epoch": 1, "link_token_sha256": "0" * 64},
                                "ck_key_wrap_link_epoch"),
    "a direct row to the team": (lambda w: {**_team_row(w), "kind": "direct"}, "ck_key_wrap_team_kind"),
    "a team row to a person": (lambda w: {"kind": "team"}, "ck_key_wrap_team_kind"),
    "the team without its component": (lambda w: {**_team_row(w), "recipient_user_component_id": w.comp.id,
                                                  "recipient_team_component_id": None},
                                       "ck_key_wrap_team_component"),
    "a person sealed to a team component": (lambda w: {"recipient_user_component_id": None,
                                                       "recipient_team_component_id": w.team.id},
                                            "ck_key_wrap_team_component"),
    "an unknown kind": (lambda w: {"kind": "banana"}, "ck_key_wrap_kind"),
    "a negative epoch": (lambda w: {"epoch": -1}, "ck_key_wrap_epoch"),
}


@pytest.mark.parametrize("name", sorted(ALLOWED))
def test_each_kind_of_row_the_design_has_is_taken(make, name):
    db = make()
    w = _kinds(db)
    _wrap(db, w.vault, w.comp, **ALLOWED[name](w))
    db.commit()


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_a_row_of_no_kind_the_design_has_is_refused_by_its_own_check(make, name):
    """Each case breaks one rule and keeps the others, so each check is the only one that refuses it. Mutations: any
    of the six checks gone: caught."""
    db = make()
    w = _kinds(db)
    values, check = REFUSED[name]
    with pytest.raises(IntegrityError, match=check):
        _wrap(db, w.vault, w.comp, **values(w))


def test_the_checks_of_a_wraps_kind_are_the_designs():
    """The four checks of the row kinds, in the words the start adds them with."""
    checks = {c.name: str(c.sqltext) for c in m.KeyWrap.__table__.constraints if isinstance(c, m.CheckConstraint)}
    assert {name: checks.get(name) for name in ("ck_key_wrap_subject", "ck_key_wrap_link_epoch",
                                                "ck_key_wrap_team_kind", "ck_key_wrap_team_component")} == {
        "ck_key_wrap_subject": "kind = 'linktoken' OR (subject_type = 'vault' AND vault_id IS NOT NULL "
                               "AND vault_id = subject_id)",
        "ck_key_wrap_link_epoch": "kind <> 'linktoken' OR epoch = 0",
        "ck_key_wrap_team_kind": "(kind = 'team') = (recipient_type = 'team')",
        "ck_key_wrap_team_component": "(recipient_type = 'team') = (recipient_team_component_id IS NOT NULL)",
    }


def test_a_wraps_component_belongs_to_its_recipient():
    """Two composite foreign keys: a person's component with the person's id, a team component with its vault's,
    each to a unique key of the component table; deleting the component takes the row. PostgreSQL refuses a
    component of another person or vault (tests/test_pq_wraps_pg.py). Mutation: either key gone: caught."""
    found = {fk.name: ([c.name for c in fk.columns], [e.target_fullname for e in fk.elements], fk.ondelete)
             for fk in m.KeyWrap.__table__.foreign_key_constraints if len(fk.columns) > 1}
    assert found == {
        "fk_key_wrap_user_component_owner": (["recipient_user_component_id", "recipient_id"],
                                             ["user_key_components.id", "user_key_components.user_id"], "CASCADE"),
        "fk_key_wrap_team_component_vault": (["recipient_team_component_id", "recipient_id"],
                                             ["vault_team_key_components.id", "vault_team_key_components.vault_id"],
                                             "CASCADE"),
    }


# Every unique key of the new tables, by its columns in order.
UNIQUE_KEYS = {
    "uq_user_key_component_generation": ("user_id", "key_suite_id", "generation"),
    "uq_user_key_component_fingerprint": ("user_id", "key_suite_id", "fingerprint"),
    "uq_user_key_component_owner": ("id", "user_id"),
    "uq_vault_team_key_component": ("vault_id", "team_generation", "role", "key_suite_id"),
    "uq_vault_team_key_component_vault": ("id", "vault_id"),
    "uq_key_wrap": ("kind", "subject_type", "subject_id", "recipient_type", "recipient_id",
                    "recipient_user_component_id", "recipient_team_component_id", "epoch", "wrap_suite_id"),
    "uq_key_wrap_report": ("wrap_id", "reporter_id"),
    "uq_zk_envelope_fetch_client": ("user_id", "client_kind", "client_ref"),
}


def test_each_unique_key_of_the_new_tables_names_its_columns():
    """Mutations: a column taken out of any unique key, or a unique key gone: caught."""
    found = {c.name: tuple(col.name for col in c.columns) for t in NEW_TABLES
             for c in m.Base.metadata.tables[t].constraints if isinstance(c, m.UniqueConstraint)}
    assert found == UNIQUE_KEYS


def test_a_team_generation_has_one_component_of_each_role_and_key_type(make):
    """A wrap and a proof component of the same generation and key type: both taken; a second of either: refused."""
    db = make()
    vault = _vault(db, _person(db))
    _team_component(db, vault, "wrap")
    _team_component(db, vault, "proof")
    db.commit()
    for role in ("wrap", "proof"):
        with pytest.raises(IntegrityError, match="uq_vault_team_key_component|UNIQUE"):
            _team_component(db, vault, role)
        db.rollback()


def test_one_report_per_wrap_and_reporter_and_only_the_three_states(make):
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    wrap = _wrap(db, _vault(db, ada), _component(db, ada))
    for who in (ada, bob):
        db.add(m.KeyWrapReport(wrap_id=wrap.id, reporter_id=who.id, wrap_sha256="0" * 64, state="open"))
    db.commit()
    db.add(m.KeyWrapReport(wrap_id=wrap.id, reporter_id=ada.id, wrap_sha256="1" * 64, state="closed"))
    with pytest.raises(IntegrityError, match="UNIQUE"):
        db.commit()
    db.rollback()
    db.add(m.KeyWrapReport(wrap_id=wrap.id, reporter_id=_person(db, "carol").id, wrap_sha256="0" * 64,
                           state="lapsed"))
    with pytest.raises(IntegrityError, match="ck_key_wrap_report_state"):
        db.commit()


def test_one_fetch_record_per_client_of_a_person(make):
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    for user, kind, ref in ((ada, "token", "t1"), (ada, "web-session", "t1"), (ada, "token", "t2"),
                            (bob, "token", "t1")):
        db.add(m.ZkEnvelopeFetch(user_id=user.id, client_kind=kind, client_ref=ref))
    db.commit()
    db.add(m.ZkEnvelopeFetch(user_id=ada.id, client_kind="token", client_ref="t1"))
    with pytest.raises(IntegrityError, match="UNIQUE"):
        db.commit()


def test_a_wrap_of_another_epoch_is_another_row(make):
    """The epoch is part of a wrap's unique key: the same recipient's wrap of the next epoch is one more row. On
    PostgreSQL, where the empty component column counts as equal, the same epoch twice is refused
    (tests/test_pq_wraps_pg.py)."""
    db = make()
    ada = _person(db)
    vault, comp = _vault(db, ada), _component(db, ada)
    team = _team_component(db, vault)
    for epoch in (1, 2):
        _wrap(db, vault, comp, epoch=epoch)
        _wrap(db, vault, comp, kind="team", recipient_type="team", recipient_id=vault.id,
              recipient_user_component_id=None, recipient_team_component_id=team.id, epoch=epoch)
    db.commit()


def _found_by_an_index(column) -> bool:
    """Whether an index or a unique key of the column's table starts with it."""
    table = column.table
    keys = [list(c.columns) for c in table.constraints if isinstance(c, m.UniqueConstraint)]
    keys += [list(i.columns) for i in table.indexes]
    return list(table.primary_key.columns)[:1] == [column] or any(key[:1] == [column] for key in keys)


def test_each_column_of_the_new_tables_that_names_an_account_or_a_component_has_an_index():
    """Deleting an account, a vault or a component looks for the rows that name it: through an index, not by reading
    the table. The start makes the indexes on a table an earlier build of this release made. Mutation: an index
    gone: caught."""
    columns = [list(fk.columns)[0] for t in NEW_TABLES for fk in m.Base.metadata.tables[t].foreign_key_constraints]
    assert len(columns) >= 15, "the foreign keys are found"
    assert [str(c) for c in columns if not _found_by_an_index(c)] == []
    joined = "\n".join(api.PQ_KEY_WRAPS_DDL)
    for table, name, column in (("key_wraps", "idx_key_wrap_created_by", "created_by"),
                                ("key_wraps", "idx_key_wrap_verified_by", "verified_by"),
                                ("key_wrap_reports", "idx_key_wrap_report_closed_by", "closed_by"),
                                ("vault_team_key_components", "idx_vault_team_key_component_created_by",
                                 "created_by"),
                                ("zk_account_challenges", "idx_zk_account_challenge_component", "component_id")):
        (index,) = [i for i in m.Base.metadata.tables[table].indexes if i.name == name]
        assert [c.name for c in index.columns] == [column], name
        assert f"CREATE INDEX IF NOT EXISTS {name} ON {table} ({column})" in joined, name


# --------------------------------------------------------------------------- the version-2 wrap columns

@pytest.mark.parametrize("model, wrap", [(m.VaultMemberKey, "encrypted_dek"),
                                         (m.VaultMemberIndexKey, "encrypted_index_key")])
def test_the_version_2_wrap_is_nullable_as_a_pair(make, model, wrap):
    db = make()
    ada = _person(db)
    vault = _vault(db, ada)
    table = model.__table__
    assert table.c[wrap].nullable and table.c.ephemeral_public_key.nullable and table.c.retired_at.nullable
    db.add(model(vault_id=vault.id, user_id=ada.id, **{wrap: None, "ephemeral_public_key": None},
                 retired_at=NOW))
    db.commit()
    for values in ({wrap: "w", "ephemeral_public_key": None}, {wrap: None, "ephemeral_public_key": "e"}):
        db.add(model(vault_id=vault.id, user_id=_person(db, "bob").id, **values))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()


def test_a_row_an_earlier_release_wrote_reads_as_before(make):
    """A member's row with both version-2 values, written without the new columns as an earlier release writes it:
    every value reads back, the compatibility alias included, and retired_at is empty."""
    db = make()
    ada = _person(db)
    vault = _vault(db, ada)
    db.execute(text("INSERT INTO vault_member_keys (id, vault_id, user_id, encrypted_dek, ephemeral_public_key, "
                    "wrapping_algorithm, key_version, is_active) VALUES (:id, :v, :u, 'wrapped', 'eph', "
                    "'ECDH-AES-256-GCM', 1, 1)"), {"id": str(uuid.uuid4()), "v": str(vault.id), "u": str(ada.id)})
    db.execute(text("INSERT INTO vault_member_index_keys (id, vault_id, user_id, encrypted_index_key, "
                    "ephemeral_public_key, index_key_version, is_active) VALUES (:id, :v, :u, 'idx', 'eph', 1, 1)"),
               {"id": str(uuid.uuid4()), "v": str(vault.id), "u": str(ada.id)})
    db.commit()
    db.expire_all()
    (row,) = db.query(m.VaultMemberKey).all()
    assert (row.encrypted_dek, row.wrapped_dek, row.ephemeral_public_key, row.retired_at, row.activation_count) == (
        "wrapped", "wrapped", "eph", None, 1)
    (index,) = db.query(m.VaultMemberIndexKey).all()
    assert (index.encrypted_index_key, index.ephemeral_public_key, index.retired_at) == ("idx", "eph", None)
    fresh = db.get(m.Vault, vault.id)
    assert (fresh.pq_state, fresh.v3_only_epoch, fresh.retirement_epoch, fresh.v2_removed_at) == (
        None, None, None, None)


# --------------------------------------------------------------------------- a member's activations

def _member_key(db, vault, user, **values):
    row = m.VaultMemberKey(vault_id=vault.id, user_id=user.id, wrapped_dek="w", ephemeral_public_key="e",
                           key_version=values.pop("key_version", 1), **values)
    db.add(row)
    db.commit()
    return row


def test_switching_a_members_row_on_again_counts_one_more(make):
    """Made active: 1. Switched off: unchanged. On again: 2, then 3. Writing True on a row that is on, or any other
    change, adds nothing. Mutations: the update listener gone, or counting every write of True: caught."""
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    row = _member_key(db, _vault(db, ada), bob)
    assert row.activation_count == 1
    seen = []
    for active in (False, True, True, False, True):
        row.is_active = active
        row.granted_at = NOW
        db.commit()
        seen.append(row.activation_count)
    assert seen == [1, 2, 2, 2, 3]
    row.wrapped_dek = "rewrapped"
    db.commit()
    assert row.activation_count == 3


def test_a_row_made_inactive_starts_at_0_and_a_row_left_to_its_default_at_1(make):
    db = make()
    ada = _person(db)
    vault = _vault(db, ada)
    off = _member_key(db, vault, ada, is_active=False)
    assert off.activation_count == 0
    off.is_active = True
    db.commit()
    assert off.activation_count == 1
    on = _member_key(db, vault, ada, key_version=2, is_active=None)
    db.refresh(on)
    assert (on.is_active, on.activation_count) == (True, 1)


@pytest.mark.parametrize("model, wrap", [(m.VaultMemberKey, "encrypted_dek"),
                                         (m.VaultMemberIndexKey, "encrypted_index_key")])
def test_a_classical_wrap_written_into_a_retired_row_ends_its_retirement(make, model, wrap):
    """A retired row switched on again with a version-2 wrap, as a share does (app/api/ecc_router.py), holds one
    again: retired_at is cleared, so the row no longer counts as retired. Another write, switching the row on without
    a wrap included, leaves it. Mutation: the listener gone from either table: caught."""
    db = make()
    ada = _person(db)
    row = model(vault_id=_vault(db, ada).id, user_id=ada.id, **{wrap: None, "ephemeral_public_key": None},
                retired_at=NOW, is_active=False)
    db.add(row)
    db.commit()
    row.granted_at = NOW
    row.is_active = True
    db.commit()
    assert row.retired_at == NOW, "switched on with no wrap: still retired"
    row.is_active = False
    db.commit()
    setattr(row, wrap, "w")
    row.ephemeral_public_key = "e"
    row.is_active = True
    db.commit()
    db.expire_all()
    assert (getattr(row, wrap), row.retired_at) == ("w", None)


def test_the_count_is_exact_when_the_value_before_was_not_loaded(make):
    """The row switched off by another session, then on in this one without reading it first: one more; switched on
    when it already was, unread: nothing more. The UPDATE decides from the row itself. Mutation: the CASE dropped
    (always one more): caught."""
    db, other = make(), make()
    ada = _person(db)
    row = _member_key(db, _vault(db, ada), ada)
    rid = row.id
    db.expire(row)
    other.query(m.VaultMemberKey).filter_by(id=rid).update({"is_active": False})
    other.commit()
    row.is_active = True
    db.commit()
    assert row.activation_count == 2
    db.expire(row)
    row.is_active = True
    db.commit()
    assert row.activation_count == 2


_ROOT = Path(__file__).resolve().parents[1]


_BULK = {"insert", "update", "bulk_save_objects", "bulk_insert_mappings", "bulk_update_mappings"}


def _writes_outside_the_orm(source: str):
    """What in ``source`` writes vault_member_keys around the ORM's per-row flush: SQL text that inserts a row or
    sets is_active, a Core insert or update of the table, and a bulk query update or bulk save of the model."""
    if "VaultMemberKey" not in source and "vault_member_keys" not in source:
        return []
    lines = source.splitlines()

    def segment(node):
        rows = lines[node.lineno - 1:node.end_lineno]
        return "\n".join(rows)

    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            sql = " ".join(node.value.split()).lower()
            if "insert into vault_member_keys" in sql or ("update vault_member_keys" in sql and "is_active" in sql):
                found.append(node.value[:60])
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _BULK:
            receiver = segment(node.func.value)
            if node.func.attr in {"insert", "update"}:
                hit = "VaultMemberKey" in receiver or "vault_member_keys" in receiver
            else:
                hit = "VaultMemberKey" in segment(node)
            if hit:
                found.append(segment(node).strip()[:60])
    return found


def test_every_write_that_switches_a_members_row_on_passes_the_count():
    """The count is kept by the model's listeners, which see each row the ORM writes. Every code path that makes
    or switches on a member's row (making a vault, sharing it, bringing back a switched-off copy, a rotation's new
    epoch) does so through the ORM; nothing in the application writes the table around it. A new path that did
    (raw SQL, a Core statement, a bulk update) would switch rows on without counting: this fails on it."""
    bad = {}
    for path in sorted((_ROOT / "app").rglob("*.py")):
        found = _writes_outside_the_orm(path.read_text(encoding="utf-8"))
        if found:
            bad[str(path.relative_to(_ROOT))] = found
    assert bad == {}
    sample = ("db.query(VaultMemberKey).filter(VaultMemberKey.id == 1).update({'is_active': True})\n"
              "db.execute(text('UPDATE vault_member_keys SET is_active = true'))\n"
              "db.execute(VaultMemberKey.__table__.insert().values(x=1))\n"
              "db.bulk_save_objects([VaultMemberKey()])\n"
              "settings.update(name='x')\n")
    assert len(_writes_outside_the_orm(sample)) == 4, "the scan sees each way around the ORM and nothing else"


# --------------------------------------------------------------------------- what a report and a vault keep

def test_a_report_names_the_activation_of_the_key_row_it_was_made_under(make):
    """A report keeps the reporter's key row and that row's count of activations when it was made. Removing the
    member and sharing with them again switches the same row on again: its id is unchanged, its count is not, so
    the report reads as made under an activation that has ended. Mutation: the column gone: caught."""
    column = m.KeyWrapReport.__table__.c.reporter_key_row_activation
    assert isinstance(column.type, m.Integer) and column.nullable, "NULL for a report made through a name-index row"
    db = make()
    ada = _person(db)
    vault = _vault(db, ada)
    held = _member_key(db, vault, ada)
    wrap = _wrap(db, vault, _component(db, ada))
    report = m.KeyWrapReport(wrap_id=wrap.id, reporter_id=ada.id, wrap_sha256="0" * 64, state="open",
                             reporter_key_row_id=held.id, reporter_key_row_activation=held.activation_count)
    db.add(report)
    db.commit()

    def stands():
        db.expire_all()
        row = db.get(m.VaultMemberKey, report.reporter_key_row_id)
        return bool(row.is_active) and row.activation_count == report.reporter_key_row_activation

    assert stands()
    held.is_active = False
    db.commit()
    assert not stands()
    held.is_active = True               # shared with them again: the same row
    db.commit()
    assert (held.id, held.activation_count) == (report.reporter_key_row_id, 2)
    assert not stands(), "a new holding: the report made under the first one stays lapsed"


def _joined(db, vault, user, at):
    db.execute(m.vault_members.insert().values(vault_id=vault.id, user_id=user.id, added_at=at))
    db.commit()


def _left(db, vault, user):
    db.execute(m.vault_members.delete().where(m.vault_members.c.vault_id == vault.id,
                                              m.vault_members.c.user_id == user.id))
    db.commit()


def _index_report(db, vault, user, at):
    """A report by ``user`` at ``at`` on a name-index wrap sealed to them, made through their name-index row."""
    component = _component(db, user)
    index_row = m.VaultMemberIndexKey(vault_id=vault.id, user_id=user.id, encrypted_index_key="w",
                                      ephemeral_public_key="e")
    db.add(index_row)
    db.flush()
    wrap = _wrap(db, vault, component, kind="index")
    report = m.KeyWrapReport(wrap_id=wrap.id, reporter_id=user.id, wrap_sha256="0" * 64, state="open",
                             reported_at=at, reporter_key_row_id=index_row.id, reporter_key_row_activation=None,
                             reporter_component_id=component.id)
    db.add(report)
    db.commit()
    return report, index_row


def test_a_name_index_report_lapses_when_its_reporter_is_removed_and_stays_lapsed_when_added_again(make):
    """A name-index row keeps no count, so membership tells the holding: a removal deletes the member's
    vault_members row and adding them again inserts one with a later added_at. The report stands while they are a
    member added no later than it; it lapses at the removal and stays lapsed after they are added again, though
    their name-index row is switched on again; their new report stands. Mutation: membership read without its
    added_at: caught."""
    from datetime import timedelta
    from app.core import key_wrap_reports as kwr
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    vault = _vault(db, ada)
    _joined(db, vault, bob, NOW)
    report, index_row = _index_report(db, vault, bob, NOW + timedelta(hours=1))
    assert kwr.stands(db, report)
    _left(db, vault, bob)
    index_row.is_active = False
    db.commit()
    assert not kwr.stands(db, report), "removed"
    _joined(db, vault, bob, NOW + timedelta(hours=2))
    index_row.is_active = True
    db.commit()
    assert not kwr.stands(db, report), "added again: a new holding, the report stays lapsed"
    report.reported_at = NOW + timedelta(hours=3)       # a report made in the new holding
    db.commit()
    assert kwr.stands(db, report)
    index_row.is_active = False
    db.commit()
    assert not kwr.stands(db, report), "the name-index row switched off"


def test_a_name_index_report_by_the_vaults_owner_stands_and_an_undated_membership_is_not_later(make):
    """The owner has no vault_members row: their report stands while they own the vault. A membership row written
    before added_at was filled is taken as not later than the report. Mutations: no owner rule, or an undated
    membership taken as later: caught."""
    from datetime import timedelta
    from app.core import key_wrap_reports as kwr
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    vault = _vault(db, ada)
    owners, _ = _index_report(db, vault, ada, NOW)
    assert kwr.stands(db, owners)
    vault.owner_id = bob.id
    db.commit()
    assert not kwr.stands(db, owners), "no longer the owner, and not a member"
    carol = _person(db, "carol")
    _joined(db, vault, carol, None)
    old, _ = _index_report(db, vault, carol, NOW + timedelta(hours=1))
    assert kwr.stands(db, old)


def test_a_report_with_a_count_stands_only_while_its_key_row_its_count_and_its_component_hold(make):
    """A report made through a key row stands while that row is active with the count it recorded and the component
    it names is active; switching the row off and on again (with no change of membership) makes a new holding, and
    so does retiring the component; a closed report stands for nothing. Mutations: the count not compared, or the
    component not read: caught."""
    from datetime import timedelta
    from app.core import key_wrap_reports as kwr
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    vault = _vault(db, ada)
    _joined(db, vault, bob, NOW)
    held = _member_key(db, vault, bob)
    component = _component(db, bob)
    wrap = _wrap(db, vault, component)

    def report(state="open"):
        row = m.KeyWrapReport(wrap_id=wrap.id, reporter_id=bob.id, wrap_sha256="0" * 64, state=state,
                              reported_at=NOW + timedelta(hours=1), reporter_key_row_id=held.id,
                              reporter_key_row_activation=held.activation_count, reporter_component_id=component.id)
        db.add(row)
        db.commit()
        return row

    first = report()
    assert kwr.stands(db, first)
    held.is_active = False
    db.commit()
    held.is_active = True
    db.commit()
    assert held.activation_count == 2 and not kwr.stands(db, first), "switched on again: a new holding"
    db.delete(first)
    db.commit()
    second = report()
    assert kwr.stands(db, second)
    component.status = "retired"
    db.commit()
    assert not kwr.stands(db, second), "its component retired"
    component.status = "active"
    second.state = "closed"
    db.commit()
    assert not kwr.stands(db, second), "closed"
    second.state = "recorded"
    db.commit()
    assert kwr.stands(db, second)


def test_when_a_vaults_version_2_forms_were_removed_is_kept_in_its_row_and_nothing_writes_it_yet():
    """Condition (2) of a protected vault is read from vaults.v2_removed_at, which the audit log's retention cannot
    take away. Its writer is the retirement's second transaction, which this release does not have. Mutation: the
    column gone, or written somewhere: caught."""
    column = m.Vault.__table__.c.v2_removed_at
    assert isinstance(column.type, m.DateTime) and column.nullable and column.server_default is None
    for path in sorted((_ROOT / "app").rglob("*.py")):
        if path.name == "models.py":
            continue
        source = path.read_text(encoding="utf-8")
        assert "v2_removed_at" not in source or "ADD COLUMN IF NOT EXISTS v2_removed_at" in source, path


def test_the_vaults_state_column_takes_every_state_the_design_names():
    """vaults.pq_state is written after every key write: a state longer than the column would fail that write.
    Mutation: back to 32 characters: caught."""
    import re
    design = (_ROOT / "docs" / "design" / "vault-pq-rewrap.md").read_text(encoding="utf-8")
    table = design.split("| State | Meaning |", 1)[1].split("\n\n", 1)[0]
    states = re.findall(r"^\| `([^`]+)` \|", table, re.M)
    assert "protected" in states and len(states) >= 8, states
    assert max(len(state) for state in states) <= m.Vault.__table__.c.pq_state.type.length
    assert "ADD COLUMN IF NOT EXISTS pq_state VARCHAR({})".format(m.Vault.__table__.c.pq_state.type.length) in \
        "\n".join(api.PQ_KEY_WRAPS_DDL)


def test_the_retired_rows_are_found_by_vault_through_an_index_the_start_also_makes():
    """The second marker asks which vaults have a retired member row; a partial index on the vault of retired rows
    answers that without reading every row, in a new database and in one an earlier release made."""
    (index,) = [i for i in m.VaultMemberKey.__table__.indexes if i.name == "idx_vault_member_key_retired"]
    assert [c.name for c in index.columns] == ["vault_id"] and not index.unique
    for dialect in ("postgresql", "sqlite"):
        assert str(index.dialect_options[dialect]["where"]) == "retired_at IS NOT NULL", dialect
    assert ("CREATE INDEX IF NOT EXISTS idx_vault_member_key_retired ON vault_member_keys (vault_id) "
            "WHERE retired_at IS NOT NULL") in api.PQ_KEY_WRAPS_DDL
    joined = "\n".join(api.PQ_KEY_WRAPS_DDL)
    assert joined.index("ADD COLUMN IF NOT EXISTS retired_at") < joined.index("idx_vault_member_key_retired")


def test_the_new_tables_that_keep_an_accounts_id_say_so_to_erasure_and_in_the_inventory():
    """A new table with a column that refers to an account holds a person's id: erasure does not declare it as
    holding no person, and the inventory's words for it do not say it holds no person's id."""
    import re
    from app.core import person_erase as pe
    inventory = (_ROOT / "docs" / "data-inventory.md").read_text(encoding="utf-8")
    keeping = []
    for table in NEW_TABLES:
        if not any(fk.column.table.name == "users" for fk in m.Base.metadata.tables[table].foreign_keys):
            continue
        keeping.append(table)
        assert pe.COVERAGE[table] != pe.NO_PERSON, table
        (said,) = re.findall(rf"`{table}`: (.*?)(?= `[a-z_]+`: | \|)", inventory)
        assert "no person" not in said and "nobody" not in said, table
    assert "vault_team_key_components" in keeping and "key_wraps" in keeping


def test_the_inventory_names_each_column_the_release_adds_to_an_older_table():
    """Every column the start adds to a table an earlier release made is named in the inventory's list of what
    0.41.0 added; a column of a new table is described with its table."""
    import re
    inventory = (_ROOT / "docs" / "data-inventory.md").read_text(encoding="utf-8")
    added = inventory.split("\n## What 0.41.0 added\n", 1)[1].split("\n## ", 1)[0]
    found = [re.match(r"ALTER TABLE (\w+) ADD COLUMN IF NOT EXISTS (\w+) ", s).groups()
             for s in api.PQ_KEY_WRAPS_DDL if " ADD COLUMN IF NOT EXISTS " in s]
    older = [(table, column) for table, column in found if table not in NEW_TABLES]
    assert ("vaults", "v2_removed_at") in older and ("vault_member_keys", "activation_count") in older
    assert [c for t, c in older if f"`{c}`" not in added] == []


# --------------------------------------------------------------------------- the start's statements

def test_the_start_reaches_the_tables_an_earlier_release_made():
    """Each column added to an older table is added by a statement of the start; the four version-2 columns lose NOT
    NULL; both pair checks are added only where they are missing, in the words the models give them."""
    joined = "\n".join(api.PQ_KEY_WRAPS_DDL)
    for table, column in (("vaults", "pq_state"), ("vaults", "v3_only_epoch"), ("vaults", "retirement_epoch"),
                          ("vaults", "v2_removed_at"), ("vault_member_keys", "retired_at"),
                          ("vault_member_index_keys", "retired_at"), ("vault_member_keys", "activation_count"),
                          ("key_wrap_reports", "reporter_key_row_activation")):
        assert f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} " in joined, (table, column)
    assert ("ALTER TABLE vault_member_keys ADD COLUMN IF NOT EXISTS activation_count INTEGER NOT NULL DEFAULT 1"
            in joined), "a row written before counts as activated once"
    for table, column in (("vault_member_keys", "encrypted_dek"), ("vault_member_keys", "ephemeral_public_key"),
                          ("vault_member_index_keys", "encrypted_index_key"),
                          ("vault_member_index_keys", "ephemeral_public_key")):
        assert f"ALTER TABLE {table} ALTER COLUMN {column} DROP NOT NULL" in joined, (table, column)
    for model in (m.VaultMemberKey, m.VaultMemberIndexKey):
        (check,) = [c for c in model.__table__.constraints if str(getattr(c, "name", "")).endswith("_v2_pair")]
        assert f"NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = '{check.name}'" in joined
        assert f"ADD CONSTRAINT {check.name}\n      CHECK ({check.sqltext})" in joined
    import inspect
    assert "*PQ_KEY_WRAPS_DDL," in inspect.getsource(api._run_lightweight_migrations)


def test_the_start_adds_a_wraps_checks_and_foreign_keys_where_they_are_missing():
    """On a key_wraps table an earlier build of this release made, each check of a wrap's kind and both composite
    foreign keys are added only where missing, in the words of the models, the unique keys they name first."""
    joined = "\n".join(api.PQ_KEY_WRAPS_DDL)
    for name in ("ck_key_wrap_subject", "ck_key_wrap_link_epoch", "ck_key_wrap_team_kind",
                 "ck_key_wrap_team_component"):
        (check,) = [c for c in m.KeyWrap.__table__.constraints if getattr(c, "name", None) == name]
        assert f"NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = '{name}'" in joined, name
        assert f"ADD CONSTRAINT {name}\n      CHECK ({check.sqltext})" in joined, name
    for fk in [c for c in m.KeyWrap.__table__.foreign_key_constraints if len(c.columns) > 1]:
        target = fk.elements[0].column.table
        (unique,) = [u for u in target.constraints if isinstance(u, m.UniqueConstraint)
                     and [c.name for c in u.columns] == [e.column.name for e in fk.elements]]
        added = (f"ADD CONSTRAINT {fk.name}\n      FOREIGN KEY ({', '.join(c.name for c in fk.columns)}) "
                 f"REFERENCES {target.name} ({', '.join(e.column.name for e in fk.elements)})\n      ON DELETE CASCADE")
        assert added in joined, fk.name
        assert joined.index(f"ADD CONSTRAINT {unique.name} UNIQUE") < joined.index(added), fk.name


def test_the_least_postgresql_for_a_database_of_ones_own_is_named():
    """A wrap's unique key counts its empty component column as equal (NULLS NOT DISTINCT), which PostgreSQL has
    from 15 on: .env.example and the notes of this release say so. Mutation: either sentence gone: caught."""
    (unique,) = [c for c in m.KeyWrap.__table__.constraints if getattr(c, "name", None) == "uq_key_wrap"]
    assert unique.dialect_options["postgresql"]["nulls_not_distinct"] is True
    assert "A database of your own must be PostgreSQL 15 or later" in (_ROOT / ".env.example").read_text(
        encoding="utf-8")
    notes = " ".join((_ROOT / "docs" / "release-notes" / "0.41.0.md").read_text(encoding="utf-8").split())
    before = notes.split("### Before you upgrade", 1)[1].split(" ### ", 1)[0]
    assert "**A database of your own must be PostgreSQL 15 or later.**" in before
