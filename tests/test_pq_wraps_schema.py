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
import base64
import hashlib
import uuid
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, OperationalError

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.crypto_suites import REGISTRY  # noqa: E402

pytestmark = pytest.mark.unit

HYBRID = 0x0102
NOW = datetime(2026, 12, 20, 12, 0, 0)
BLOB = "eA=="       # a wrap's bytes, here the one byte b"x", in the canonical base64 the column holds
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
    """A person's component; a retired one with the time it was retired, as every retirement writes."""
    key = key or uuid.uuid4().hex
    row = m.UserKeyComponent(user_id=user.id, key_suite_id=HYBRID, generation=generation,
                             public_key=key, fingerprint=_fingerprint(HYBRID, key), status=status,
                             retired_at=NOW if status == "retired" else None)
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
               wrap_suite_id=0x0204, blob=BLOB)
    row.update(values)
    row = m.KeyWrap(**row)
    db.add(row)
    db.flush()
    return row


# --------------------------------------------------------------------------- the tables

# The tables that have a writer, and the one module that writes each: a person's post-quantum keys.
WRITTEN_BY = {"UserKeyComponent(": "hybrid_keys.py", "UserKeyGeneration(": "hybrid_keys.py",
              "ZkAccountChallenge(": "hybrid_keys.py", "ZkEnvelopeFetch(": "hybrid_keys.py",
              "ZkWebOnlyChoice(": "hybrid_keys.py"}


def test_the_new_tables_are_declared_and_only_their_writer_writes_them():
    """Readers ship before writers: no source outside the models constructs a row of the new tables, but for the
    tables in WRITTEN_BY, which only their own module writes."""
    import re
    from pathlib import Path
    for table in NEW_TABLES:
        assert table in m.Base.metadata.tables, table
    classes = ("UserKeyComponent(", "UserKeyGeneration(", "VaultTeamKeyComponent(", "KeyWrap(", "KeyWrapReport(",
               "ZkAccountChallenge(", "ZkEnvelopeFetch(", "ZkWebOnlyChoice(")
    assert set(WRITTEN_BY) <= set(classes)
    root = Path(__file__).resolve().parent.parent / "app"
    written = set()
    for path in root.rglob("*.py"):
        if path.name == "models.py":
            continue
        source = path.read_text(encoding="utf-8")
        for c in classes:
            # constructed: the class name called, after anything but a letter, a digit or an underscore
            if re.search(r"(?<![A-Za-z0-9_])" + re.escape(c), source):
                assert WRITTEN_BY.get(c) == path.name, (c, path)
                written.add(c)
    assert written == set(WRITTEN_BY), "a table listed as written that nothing writes"


def test_the_foreign_keys_cascade_or_clear_as_the_plan_settles_them():
    """Every foreign key of each column, the composite ones beside the single ones: a column in two keys answers
    for both, so a single-column key that lost its cascade (on PostgreSQL it would refuse the deletion the composite
    key cascades) is not hidden. Mutation: the cascade of any one key gone: caught."""
    want = {
        ("user_key_components", "user_id"): ["CASCADE"], ("user_key_generations", "user_id"): ["CASCADE"],
        ("vault_team_key_components", "vault_id"): ["CASCADE"],
        ("vault_team_key_components", "created_by"): ["SET NULL"],
        ("key_wraps", "vault_id"): ["CASCADE"],
        # alone, with the recipient, and with the recipient and the status in a composite key
        ("key_wraps", "recipient_user_component_id"): ["CASCADE", "CASCADE", "CASCADE"],
        # a team component's rows are deleted before it, never by it: only with its status and vault
        ("key_wraps", "recipient_team_component_id"): ["NO ACTION"],
        # with the component, in the three composite keys
        ("key_wraps", "recipient_id"): ["CASCADE", "CASCADE", "NO ACTION"],
        ("key_wraps", "recipient_user_component_state"): ["CASCADE"],
        ("key_wraps", "recipient_team_component_state"): ["NO ACTION"],
        ("key_wraps", "created_by"): ["SET NULL"], ("key_wraps", "verified_by"): ["SET NULL"],
        ("key_wrap_reports", "wrap_id"): ["CASCADE"],               # with the vault, in the composite key
        ("key_wrap_reports", "reporter_id"): ["CASCADE"],
        ("key_wrap_reports", "vault_id"): ["CASCADE", "CASCADE"],   # alone, and with the wrap in the composite key
        ("key_wrap_reports", "closed_by"): ["SET NULL"], ("zk_account_challenges", "user_id"): ["CASCADE"],
        ("zk_account_challenges", "component_id"): ["CASCADE"], ("zk_envelope_fetches", "user_id"): ["CASCADE"],
        ("zk_web_only_choices", "user_id"): ["CASCADE"],
    }
    found = {}
    for t in NEW_TABLES:
        for fk in m.Base.metadata.tables[t].foreign_keys:
            found.setdefault((t, fk.parent.name), []).append(fk.ondelete or "NO ACTION")
    assert {key: sorted(rules) for key, rules in found.items()} == want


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
                              fingerprint=first.fingerprint, status="retired", retired_at=NOW))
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


@pytest.mark.parametrize("values, check", [
    ({"status": "waiting"}, "ck_user_key_component_status"), ({"generation": 0}, "ck_user_key_component_generation"),
    ({"key_suite_id": 0}, "ck_user_key_component_suite_range"),
    ({"key_suite_id": 0xffff}, "ck_user_key_component_suite_range"),
    ({"status": "retired"}, "ck_user_key_component_retired"),
    ({"retired_at": NOW}, "ck_user_key_component_retired"),
    ({"status": "pending-pop", "retired_at": NOW}, "ck_user_key_component_retired"),
])
def test_a_component_out_of_its_values_is_refused(make, values, check):
    """Each case breaks one check. A suite id is two bytes, never 0x0000 or 0xffff; a component is retired exactly
    when it has the time it was retired. Mutations: the range check, or the check of the two together, gone:
    caught."""
    db = make()
    ada = _person(db)
    row = dict(user_id=ada.id, key_suite_id=HYBRID, generation=1, public_key="k", fingerprint="a" * 96,
               status="active")
    row.update(values)
    db.add(m.UserKeyComponent(**row))
    with pytest.raises(IntegrityError, match=check):
        db.commit()


def test_a_suite_id_takes_every_two_byte_value_but_the_two_ends(make):
    """1, 0x8001 (more than a smallint holds) and 65534 are taken in each of the four columns of a suite id; the
    columns are integers, never smallints. Mutation: a column back to a smallint (PostgreSQL refuses 0x8001,
    tests/test_pq_wraps_pg.py), or its range check gone: caught."""
    for table, column in (("user_key_components", "key_suite_id"), ("user_key_generations", "key_suite_id"),
                          ("vault_team_key_components", "key_suite_id"), ("key_wraps", "wrap_suite_id")):
        assert type(m.Base.metadata.tables[table].c[column].type) is m.Integer, table
    db = make()
    ada = _person(db)
    vault = _vault(db, ada)
    for n, suite in enumerate((1, 0x8001, 0xfffe)):
        db.add(m.UserKeyComponent(user_id=ada.id, key_suite_id=suite, generation=1, public_key=f"k{n}",
                                  fingerprint="a" * 96, status="active"))
        db.add(m.UserKeyGeneration(user_id=ada.id, key_suite_id=suite, last_generation=1))
        team = m.VaultTeamKeyComponent(vault_id=vault.id, team_generation=1, role="wrap", key_suite_id=suite,
                                       public_key=f"t{n}", fingerprint="b" * 96, status="active")
        db.add(team)
        db.flush()
        db.add(m.KeyWrap(kind="team", subject_type="vault", subject_id=vault.id, vault_id=vault.id,
                         recipient_type="team", recipient_id=vault.id, recipient_team_component_id=team.id, epoch=1,
                         wrap_suite_id=suite, blob=BLOB))
    db.commit()
    team = _team_component(db, vault, generation=2)
    for row, check in ((m.UserKeyGeneration(user_id=ada.id, key_suite_id=0xffff, last_generation=1),
                        "ck_user_key_generation_suite_range"),
                       (m.VaultTeamKeyComponent(vault_id=vault.id, team_generation=3, role="wrap", key_suite_id=0,
                                                public_key="t", fingerprint="b" * 96, status="active"),
                        "ck_vault_team_key_component_suite_range"),
                       (m.KeyWrap(kind="team", subject_type="vault", subject_id=vault.id, vault_id=vault.id,
                                  recipient_type="team", recipient_id=vault.id, recipient_team_component_id=team.id,
                                  epoch=2, wrap_suite_id=0xffff, blob=BLOB), "ck_key_wrap_suite_range")):
        db.add(row)
        with pytest.raises(IntegrityError, match=check):
            db.commit()
        db.rollback()


@pytest.mark.parametrize("values", [{"status": "retired"}, {"retired_at": NOW}])
def test_a_team_component_is_retired_exactly_when_it_has_the_time(make, values):
    """Mutation: the check of the two together gone: caught."""
    db = make()
    vault = _vault(db, _person(db))
    db.add(m.VaultTeamKeyComponent(vault_id=vault.id, team_generation=1, role="wrap", key_suite_id=HYBRID,
                                   public_key="t", fingerprint="b" * 96, status="active", retired_at=None))
    db.add(m.VaultTeamKeyComponent(vault_id=vault.id, team_generation=2, role="wrap", key_suite_id=HYBRID,
                                   public_key="u", fingerprint="b" * 96, status="retired", retired_at=NOW))
    db.commit()
    row = dict(vault_id=vault.id, team_generation=3, role="wrap", key_suite_id=HYBRID, public_key="v",
               fingerprint="b" * 96, status="active")
    row.update(values)
    db.add(m.VaultTeamKeyComponent(**row))
    with pytest.raises(IntegrityError, match="ck_vault_team_key_component_retired"):
        db.commit()


@pytest.mark.parametrize("generation", [0, -1])
def test_a_team_generation_is_one_or_more(make, generation):
    """Design section 5.2: a generation is 1 to 2^31 - 1. Mutation: the check gone: caught."""
    db = make()
    vault = _vault(db, _person(db))
    _team_component(db, vault, generation=1)
    db.commit()
    db.add(m.VaultTeamKeyComponent(vault_id=vault.id, team_generation=generation, role="wrap", key_suite_id=HYBRID,
                                   public_key="t", fingerprint="b" * 96, status="active"))
    with pytest.raises(IntegrityError, match="ck_vault_team_key_component_generation"):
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
                         recipient_type="user", recipient_id=ada.id, epoch=3, wrap_suite_id=0x0204, blob=BLOB))
        db.flush()
    db.rollback()


def test_a_link_wrap_and_only_a_link_wrap_names_the_links_address(make):
    db = make()
    ada = _person(db)
    comp = _component(db, ada)
    vault = _vault(db, ada)
    link = {"subject_type": "note-link", "subject_id": uuid.uuid4(), "vault_id": None}
    _wrap(db, vault, comp, kind="linktoken", epoch=0, link_token_sha256="0" * 64, **link)
    db.commit()
    for values in ({"kind": "linktoken", "epoch": 0, **link}, {"kind": "direct", "link_token_sha256": "0" * 64}):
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
    link = {"kind": "linktoken", "epoch": 0, "link_token_sha256": "0" * 64, "subject_type": "upload-link",
            "subject_id": uuid.uuid4(), "vault_id": None}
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
    """A person's component, a vault, its team component, another vault and its team component, and a link's id:
    what the rows below name."""
    ada = _person(db)
    comp = _component(db, ada)
    vault, other = _vault(db, ada), _vault(db, ada)
    return SimpleNamespace(ada=ada, comp=comp, vault=vault, other=other, team=_team_component(db, vault),
                           other_team=_team_component(db, other), link=uuid.uuid4())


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
                                "ck_key_wrap_epoch_zero"),
    "a direct row at epoch 0": (lambda w: {"epoch": 0}, "ck_key_wrap_epoch_zero"),
    "a link token with the vault as its subject": (lambda w: {"kind": "linktoken", "epoch": 0,
                                                              "link_token_sha256": "0" * 64},
                                                   "ck_key_wrap_link_subject"),
    "a direct row to the team": (lambda w: {**_team_row(w), "kind": "direct"}, "ck_key_wrap_team_kind"),
    "a team row to a person": (lambda w: {"kind": "team"}, "ck_key_wrap_team_kind"),
    "the team without its component": (lambda w: {**_team_row(w), "recipient_user_component_id": w.comp.id,
                                                  "recipient_team_component_id": None},
                                       "ck_key_wrap_team_component"),
    # The other vault's team and its own component, which the composite foreign key takes: its vault's deletion
    # would take this vault's row.
    "a team row sealed to another vault's team": (lambda w: {**_team_row(w), "recipient_id": w.other.id,
                                                             "recipient_team_component_id": w.other_team.id},
                                                  "ck_key_wrap_team_vault"),
    "a person sealed to a team component": (lambda w: {"recipient_user_component_id": None,
                                                       "recipient_team_component_id": w.team.id},
                                            "ck_key_wrap_team_component"),
    "an unknown kind": (lambda w: {"kind": "banana"}, "ck_key_wrap_kind"),
    "a link of no kind the context has": (lambda w: {"kind": "linktoken", "subject_type": "paste-link",
                                                     "subject_id": w.link, "vault_id": None, "epoch": 0,
                                                     "link_token_sha256": "0" * 64}, "ck_key_wrap_subject_type"),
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
    of the ten checks gone: caught."""
    db = make()
    w = _kinds(db)
    values, check = REFUSED[name]
    with pytest.raises(IntegrityError, match=check):
        _wrap(db, w.vault, w.comp, **values(w))


def test_the_checks_of_a_wraps_kind_are_the_designs():
    """The six checks of the row kinds, in the words the start adds them with."""
    checks = {c.name: str(c.sqltext) for c in m.KeyWrap.__table__.constraints if isinstance(c, m.CheckConstraint)}
    assert "ck_key_wrap_link_epoch" not in checks, "replaced by the check that epoch 0 is a link token's alone"
    assert {name: checks.get(name) for name in ("ck_key_wrap_subject", "ck_key_wrap_epoch_zero",
                                                "ck_key_wrap_link_subject", "ck_key_wrap_team_kind",
                                                "ck_key_wrap_team_component", "ck_key_wrap_team_vault")} == {
        "ck_key_wrap_subject": "kind = 'linktoken' OR (subject_type = 'vault' AND vault_id IS NOT NULL "
                               "AND vault_id = subject_id)",
        "ck_key_wrap_epoch_zero": "(kind = 'linktoken') = (epoch = 0)",
        "ck_key_wrap_link_subject": "kind <> 'linktoken' OR subject_type <> 'vault'",
        "ck_key_wrap_team_vault": "recipient_type <> 'team' OR (vault_id IS NOT NULL AND recipient_id = vault_id)",
        "ck_key_wrap_team_kind": "(kind = 'team') = (recipient_type = 'team')",
        "ck_key_wrap_team_component": "(recipient_type = 'team') = (recipient_team_component_id IS NOT NULL)",
    }


def test_a_wraps_component_belongs_to_its_recipient():
    """Three composite foreign keys, each to a unique key of the component table: a person's component with the
    person's id; the same with the row's status of that component (`active` unless the row is kept); a team
    component with its vault's id and the status. Deleting a person's component takes the row; a team component
    with a row is not deleted. PostgreSQL refuses a component of another person or vault, or one not active
    (tests/test_pq_wraps_pg.py). Mutation: any key gone, or the team's cascading: caught."""
    found = {fk.name: ([c.name for c in fk.columns], [e.target_fullname for e in fk.elements], fk.ondelete)
             for fk in m.KeyWrap.__table__.foreign_key_constraints if len(fk.columns) > 1}
    assert found == {
        "fk_key_wrap_user_component_owner": (["recipient_user_component_id", "recipient_id"],
                                             ["user_key_components.id", "user_key_components.user_id"], "CASCADE"),
        "fk_key_wrap_user_component_state": (["recipient_user_component_id", "recipient_id",
                                              "recipient_user_component_state"],
                                             ["user_key_components.id", "user_key_components.user_id",
                                              "user_key_components.status"], "CASCADE"),
        "fk_key_wrap_team_component_state": (["recipient_team_component_id", "recipient_id",
                                              "recipient_team_component_state"],
                                             ["vault_team_key_components.id", "vault_team_key_components.vault_id",
                                              "vault_team_key_components.status"], None),
    }


def test_the_status_a_wrap_names_is_active_unless_the_row_is_kept_and_only_on_its_own_side():
    """Each side's status column is stored and worked out by the database: `active` where that side's component is
    named and the row is not kept, empty otherwise, so a kept row and the other side name no status."""
    columns = m.KeyWrap.__table__.columns
    for side in ("user", "team"):
        column = columns[f"recipient_{side}_component_state"]
        assert column.computed is not None and column.computed.persisted is True, side
        assert str(column.computed.sqltext) == (f"CASE WHEN recipient_{side}_component_id IS NOT NULL AND kept_at "
                                                "IS NULL THEN 'active' END"), side


# Every unique key of the new tables, by its columns in order.
UNIQUE_KEYS = {
    "uq_user_key_component_generation": ("user_id", "key_suite_id", "generation"),
    "uq_user_key_component_fingerprint": ("user_id", "key_suite_id", "fingerprint"),
    "uq_user_key_component_owner": ("id", "user_id"),
    "uq_user_key_component_state": ("id", "user_id", "status"),
    "uq_vault_team_key_component": ("vault_id", "team_generation", "role", "key_suite_id"),
    "uq_vault_team_key_component_state": ("id", "vault_id", "status"),
    "uq_key_wrap_place_user": ("kind", "subject_type", "subject_id", "recipient_type", "recipient_id",
                               "recipient_user_component_id", "epoch", "wrap_suite_id"),
    "uq_key_wrap_place_team": ("kind", "subject_type", "subject_id", "recipient_type", "recipient_id",
                               "recipient_team_component_id", "epoch", "wrap_suite_id"),
    "uq_key_wrap_vault": ("id", "vault_id"),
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


def _report(db, wrap, who, state, sha="0" * 64):
    row = m.KeyWrapReport(wrap_id=wrap.id, vault_id=wrap.vault_id, reporter_id=who.id, wrap_sha256=sha, state=state)
    db.add(row)
    return row


def test_one_open_or_recorded_report_per_wrap_and_reporter_and_only_the_three_states(make):
    """A new write of a row keeps its closed reports, so its reporter may report the new bytes beside them (design
    sections 3.3 and 10.1): one open or recorded report per row and reporter, any number of closed ones. Mutation:
    the unique index over every state, or without its condition, or gone: caught."""
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    wrap = _wrap(db, _vault(db, ada), _component(db, ada))
    first = _report(db, wrap, ada, "open")
    _report(db, wrap, bob, "recorded")
    db.commit()
    for state in ("open", "recorded"):
        _report(db, wrap, ada, state, "1" * 64)
        with pytest.raises(IntegrityError, match="UNIQUE"):
            db.commit()
        db.rollback()
    first.state, first.closed_at = "closed", NOW
    db.commit()
    _report(db, wrap, ada, "open", "1" * 64)
    _report(db, wrap, ada, "closed", "2" * 64)
    db.commit()
    assert sorted(r.state for r in db.query(m.KeyWrapReport).filter_by(reporter_id=ada.id)) == [
        "closed", "closed", "open"]
    db.add(m.KeyWrapReport(wrap_id=wrap.id, vault_id=wrap.vault_id, reporter_id=_person(db, "carol").id,
                           wrap_sha256="0" * 64, state="lapsed"))
    with pytest.raises(IntegrityError, match="ck_key_wrap_report_state"):
        db.commit()


def test_the_crypto_inventory_counts_each_version_3_wrap_under_its_suite(make):
    """A database with version-3 wraps of two suites: each row is counted under the suite its id names, so a vault
    whose member rows carry no version-2 wrap is not judged on those rows alone."""
    from app.core import crypto_inventory as inv
    db = make()
    w = _kinds(db)
    for epoch in (1, 2, 3):
        _wrap(db, w.vault, w.comp, epoch=epoch)
    for epoch in (1, 2):
        _wrap(db, w.vault, w.comp, epoch=epoch, wrap_suite_id=0x0213, **_team_row(w))
    db.commit()
    answer = inv.answer(inv.read(db), {"self_test": "passed"})
    (store,) = [s for s in answer["stores"] if (s["table"], s["column"]) == ("key_wraps", "blob")]
    direct, team = REGISTRY.by_id("0x0204"), REGISTRY.by_id("0x0213")
    assert (direct.kind, team.kind) == ("wrap-direct", "wrap-team")
    assert {x["suite"]: x["count"] for x in store["suites"] if x["count"]} == {direct.name: 3, team.name: 2}
    assert store["unknown"] == 0
    kinds = {k["kind"]: {x["suite"]: x["count"] for x in k["suites"]} for k in answer["kinds"]}
    assert (kinds["wrap-direct"][direct.name], kinds["wrap-team"][team.name]) == (3, 2)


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
    """The epoch is part of a wrap's unique keys: the same recipient's wrap of the next epoch is one more row. The
    same place again is refused (the test of the five kinds below, and tests/test_pq_wraps_pg.py)."""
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

# Each member table, its version-2 wrap column, and the label of a row of it with no version-2 wrap.
NO_WRAP = [(m.VaultMemberKey, "encrypted_dek", "NO-V2-WRAP-DIRECT"),
           (m.VaultMemberKey, "encrypted_dek", "NO-V2-WRAP-TEAMPRIV"),
           (m.VaultMemberIndexKey, "encrypted_index_key", "NO-V2-WRAP-NAMEIDX")]


@pytest.mark.parametrize("model, wrap, none", NO_WRAP)
def test_the_version_2_wrap_is_nullable_as_a_pair(make, model, wrap, none):
    db = make()
    ada = _person(db)
    vault = _vault(db, ada)
    table = model.__table__
    assert table.c[wrap].nullable and table.c.ephemeral_public_key.nullable and table.c.retired_at.nullable
    db.add(model(vault_id=vault.id, user_id=ada.id, **{wrap: None, "ephemeral_public_key": None},
                 wrapping_algorithm=none, retired_at=NOW))
    db.commit()
    for values in ({wrap: "w", "ephemeral_public_key": None}, {wrap: None, "ephemeral_public_key": "e"}):
        db.add(model(vault_id=vault.id, user_id=_person(db, "bob").id, wrapping_algorithm=none, **values))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()


@pytest.mark.parametrize("model, wrap, none", NO_WRAP)
def test_a_row_with_no_version_2_wrap_carries_its_kinds_label_and_only_such_a_row_does(make, model, wrap, none):
    """Who holds an epoch or a team generation is read from the member rows and their label, never from key_wraps
    (design section 3.3): a row with no version-2 wrap keeps a label of its own kind that says so. Refused: no wrap
    under a version-2 label, the column's default or no label at all (each reads as a direct version-2 row), no wrap
    under another table's label, and a wrap under a label that says there is none. Taken: a wrap with no label, as a
    row written before labels. Mutation: either check gone: caught."""
    from app.core import key_wrap_algorithms as kwa
    check = "ck_vault_member_key_v2_label" if model is m.VaultMemberKey else "ck_vault_member_index_key_v2_label"
    db = make()
    ada = _person(db)
    vault = _vault(db, ada)
    db.commit()
    other = "NO-V2-WRAP-NAMEIDX" if model is m.VaultMemberKey else "NO-V2-WRAP-DIRECT"
    v2_label = kwa.TEAMPRIV_ALGO if none == "NO-V2-WRAP-TEAMPRIV" else (
        kwa.DIRECT_DEK_ALGO if model is m.VaultMemberKey else kwa.NAME_INDEX_ALGO)
    refused = [(None, v2_label), (None, "ECDH-AES-256-GCM"), (None, None), (None, other), ("w", none)]
    for n, (value, label) in enumerate(refused):
        db.add(model(vault_id=vault.id, user_id=_person(db, f"r{n}").id, **{wrap: value},
                     ephemeral_public_key=None if value is None else "e", wrapping_algorithm=label))
        with pytest.raises(IntegrityError, match=check):
            db.commit()
        db.rollback()
    db.add(model(vault_id=vault.id, user_id=ada.id, **{wrap: "w"}, ephemeral_public_key="e", wrapping_algorithm=None))
    db.commit()
    assert kwa.classify(none) == {"NO-V2-WRAP-DIRECT": "direct", "NO-V2-WRAP-TEAMPRIV": "teampriv",
                                  "NO-V2-WRAP-NAMEIDX": "name_index"}[none], "the label keeps the row's kind"


def test_the_labels_of_a_row_with_no_version_2_wrap_are_the_registrys_and_written_by_nothing_yet():
    """The three labels are registry entries of their own kinds, which no writer of this build writes (the next
    release's code that reads them ships first). The checks name exactly them. Mutation: a label out of its kind's
    set: caught."""
    from app.core import crypto_policy, crypto_suites
    from app.core import key_wrap_algorithms as kwa
    from app.core.crypto_providers import uses
    found = {s.name: (s.id, s.kind, s.label) for s in crypto_suites.REGISTRY.suites if s.label in (
        kwa.DIRECT_DEK_ALGO_NONE, kwa.TEAMPRIV_ALGO_NONE, kwa.NAME_INDEX_ALGO_NONE)}
    assert found == {
        "dv-wrap-direct-none-label": ("0x0200", "wrap-direct", "NO-V2-WRAP-DIRECT"),
        "dv-wrap-teampriv-none-label": ("0x0220", "wrap-teampriv", "NO-V2-WRAP-TEAMPRIV"),
        "dv-wrap-index-none-label": ("0x0230", "wrap-index", "NO-V2-WRAP-NAMEIDX"),
    }
    assert set(found) <= {s.name for s in uses.NOT_WRITTEN}
    assert not set(found) & set(crypto_policy.default_allowed())
    assert "'NO-V2-WRAP-DIRECT', 'NO-V2-WRAP-TEAMPRIV'" in m.VAULT_MEMBER_KEY_V2_LABEL
    assert "= 'NO-V2-WRAP-NAMEIDX'" in m.VAULT_MEMBER_INDEX_KEY_V2_LABEL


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


@pytest.mark.parametrize("model, wrap, none, label", [
    (m.VaultMemberKey, "encrypted_dek", "NO-V2-WRAP-DIRECT", "ECDH-P384-AES-GCM-DIRECT-V2"),
    (m.VaultMemberIndexKey, "encrypted_index_key", "NO-V2-WRAP-NAMEIDX", "ECDH-P384-AES-GCM-NAMEIDX-V2")])
def test_a_classical_wrap_written_into_a_retired_row_ends_its_retirement(make, model, wrap, none, label):
    """A retired row switched on again with a version-2 wrap, as a share does (app/api/ecc_router.py), holds one
    again: retired_at is cleared, so the row no longer counts as retired. Another write, switching the row on without
    a wrap included, leaves it. Mutation: the listener gone from either table: caught."""
    db = make()
    ada = _person(db)
    row = model(vault_id=_vault(db, ada).id, user_id=ada.id, **{wrap: None, "ephemeral_public_key": None},
                wrapping_algorithm=none, retired_at=NOW, is_active=False)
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
    row.wrapping_algorithm = label           # a share writes the label with the wrap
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
    report = m.KeyWrapReport(wrap_id=wrap.id, vault_id=vault.id, reporter_id=ada.id, wrap_sha256="0" * 64,
                             state="open", reporter_key_row_id=held.id,
                             reporter_key_row_activation=held.activation_count)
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
    report = m.KeyWrapReport(wrap_id=wrap.id, vault_id=vault.id, reporter_id=user.id, wrap_sha256="0" * 64,
                             state="open",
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
        row = m.KeyWrapReport(wrap_id=wrap.id, vault_id=vault.id, reporter_id=bob.id, wrap_sha256="0" * 64,
                              state=state,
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
    component.status, component.retired_at = "retired", NOW
    db.commit()
    assert not kwr.stands(db, second), "its component retired"
    component.status, component.retired_at = "active", None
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
    for name in ("ck_key_wrap_subject", "ck_key_wrap_epoch_zero", "ck_key_wrap_team_kind",
                 "ck_key_wrap_team_component"):
        (check,) = [c for c in m.KeyWrap.__table__.constraints if getattr(c, "name", None) == name]
        assert f"NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = '{name}'" in joined, name
        assert f"ADD CONSTRAINT {name}\n      CHECK ({check.sqltext})" in joined, name
    flat = " ".join(joined.split())
    for fk in [c for c in m.KeyWrap.__table__.foreign_key_constraints if len(c.columns) > 1]:
        target = fk.elements[0].column.table
        (unique,) = [u for u in target.constraints if isinstance(u, m.UniqueConstraint)
                     and [c.name for c in u.columns] == [e.column.name for e in fk.elements]]
        added = (f"ADD CONSTRAINT {fk.name} FOREIGN KEY ({', '.join(c.name for c in fk.columns)}) "
                 f"REFERENCES {target.name} ({', '.join(e.column.name for e in fk.elements)})"
                 + (f" ON DELETE {fk.ondelete};" if fk.ondelete else ";"))
        assert added in flat, fk.name
        assert flat.index(f"ADD CONSTRAINT {unique.name} UNIQUE") < flat.index(added), fk.name


def test_nothing_in_the_tables_needs_postgresql_15():
    """No unique key or index of any table counts empty values as equal (NULLS NOT DISTINCT, PostgreSQL 15 and
    later): a wrap's place is unique through one key per side instead. Mutation: the wraps' former key back:
    caught."""
    for table in m.Base.metadata.tables.values():
        for item in [*table.constraints, *table.indexes]:
            options = getattr(item, "dialect_options", {})
            assert not ("postgresql" in options and options["postgresql"].get("nulls_not_distinct")), item.name
    assert "NULLS NOT DISTINCT" not in "\n".join(api.PQ_KEY_WRAPS_DDL)


# --------------------------------------------------------------------------- the last shape before the tables ship

def test_a_wraps_hash_is_worked_out_from_its_blob_and_never_written(make):
    """blob_sha256 is the SHA-256 of the wrap's bytes, which the database works out from the stored blob (a stored
    generated column; on SQLite through dv_wrap_sha256): it follows a new blob, a value written for it is refused,
    and text that is not base64 is no wrap. Mutation: the column made an ordinary one (a hash that disagrees can be
    written): caught; the same on PostgreSQL in tests/test_pq_wraps_pg.py."""
    column = m.KeyWrap.__table__.c.blob_sha256
    assert column.computed is not None and column.computed.persisted is True
    assert str(column.computed.sqltext) == "encode(sha256(decode(blob, 'base64')), 'hex')"
    db = make()
    ada = _person(db)
    vault, comp = _vault(db, ada), _component(db, ada)
    wrap = _wrap(db, vault, comp, blob=base64.b64encode(b"a wrap").decode())
    db.commit()
    db.refresh(wrap)
    assert wrap.blob_sha256 == hashlib.sha256(b"a wrap").hexdigest()
    wrap.blob = base64.b64encode(b"written again").decode()
    db.commit()
    db.refresh(wrap)
    assert wrap.blob_sha256 == hashlib.sha256(b"written again").hexdigest()
    with pytest.raises(OperationalError, match="generated column"):
        db.execute(text("UPDATE key_wraps SET blob_sha256 = :h WHERE id = :i"), {"h": "0" * 64, "i": wrap.id.hex})
    db.rollback()
    with pytest.raises(OperationalError, match="generated column"):
        db.execute(text("INSERT INTO key_wraps (id, kind, subject_type, subject_id, vault_id, recipient_type, "
                        "recipient_id, recipient_user_component_id, epoch, wrap_suite_id, blob, blob_sha256, "
                        "created_at) VALUES (:i, 'direct', 'vault', :v, :v, 'user', :u, :c, 5, 516, :b, :h, :t)"),
                   {"i": uuid.uuid4().hex, "v": vault.id.hex, "u": ada.id.hex, "c": comp.id.hex, "b": BLOB,
                    "h": "0" * 64, "t": NOW})
    db.rollback()
    with pytest.raises(OperationalError, match="user-defined function raised exception"):
        _wrap(db, vault, comp, epoch=2, blob="not base64!")
    db.rollback()


def test_a_reports_vault_is_its_wraps_and_the_limits_are_counted_through_an_index():
    """A report names its wrap and the wrap's vault in one composite foreign key to the wrap's (id, vault_id), so
    they cannot disagree (PostgreSQL refuses another vault, tests/test_pq_wraps_pg.py); the vault alone cascades too,
    with an index; the open or recorded reports are counted per vault and per person through two partial indexes;
    a person's kept rows are found through one. The start adds each on a table an earlier build made. Mutations: the
    composite key, an index or its condition gone: caught."""
    table = m.KeyWrapReport.__table__
    assert not table.c.vault_id.nullable
    found = {fk.name: ([c.name for c in fk.columns], [e.target_fullname for e in fk.elements], fk.ondelete)
             for fk in table.foreign_key_constraints if len(fk.columns) > 1}
    assert found == {"fk_key_wrap_report_wrap_vault": (["wrap_id", "vault_id"], ["key_wraps.id", "key_wraps.vault_id"],
                                                       "CASCADE")}
    assert not [fk for fk in table.c.wrap_id.foreign_keys if fk.constraint.name != "fk_key_wrap_report_wrap_vault"]
    counted = "state IN ('open', 'recorded')"
    want = {"idx_key_wrap_report_vault": (table, ["vault_id"], None),
            "idx_key_wrap_report_vault_counted": (table, ["vault_id"], counted),
            "idx_key_wrap_report_wrap": (table, ["wrap_id"], None),
            "idx_key_wrap_kept": (m.KeyWrap.__table__, ["recipient_id", "vault_id"], "kept_at IS NOT NULL")}
    joined = "\n".join(api.PQ_KEY_WRAPS_DDL)
    for name, (owner, columns, where) in want.items():
        (index,) = [i for i in owner.indexes if i.name == name]
        assert [c.name for c in index.columns] == columns and not index.unique, name
        for dialect in ("postgresql", "sqlite"):
            said = index.dialect_options[dialect]["where"]
            assert (None if said is None else str(said)) == where, (name, dialect)
        made = f"CREATE INDEX IF NOT EXISTS {name} ON {owner.name} ({', '.join(columns)})"
        assert made + (f" WHERE {where}" if where else "") in joined, name
    assert ("ADD CONSTRAINT fk_key_wrap_report_wrap_vault\n      FOREIGN KEY (wrap_id, vault_id) REFERENCES key_wraps "
            "(id, vault_id)\n      ON DELETE CASCADE") in joined
    assert joined.index("ADD CONSTRAINT uq_key_wrap_vault UNIQUE (id, vault_id)") < joined.index(
        "ADD CONSTRAINT fk_key_wrap_report_wrap_vault")
    assert "ALTER TABLE key_wrap_reports DROP CONSTRAINT IF EXISTS key_wrap_reports_wrap_id_fkey" in joined
    # One open or recorded report per reporter and wrap, the same index answering the count per person; on a table an
    # earlier build made it is added before the unique key over every state goes.
    (standing,) = [i for i in table.indexes if i.name == "uq_key_wrap_report_standing"]
    assert [c.name for c in standing.columns] == ["reporter_id", "wrap_id"] and standing.unique
    assert {d: str(standing.dialect_options[d]["where"]) for d in ("postgresql", "sqlite")} == {
        "postgresql": counted, "sqlite": counted}
    assert not [c for c in table.constraints if isinstance(c, m.UniqueConstraint)]
    made = ("CREATE UNIQUE INDEX IF NOT EXISTS uq_key_wrap_report_standing ON key_wrap_reports (reporter_id, wrap_id) "
            f"WHERE {counted}")
    dropped = "ALTER TABLE key_wrap_reports DROP CONSTRAINT IF EXISTS uq_key_wrap_report"
    assert joined.index(made) < joined.index(dropped)


def test_a_persons_first_fetch_is_kept_once_and_a_client_keeps_only_its_last():
    """The 30-day wait counts from a person's first recorded fetch, kept in their one row of zk_web_only_choices
    and never in a client's record, so dropping records cannot start it again; the web-only choice is empty until
    made. Mutation: the first fetch back in the clients' records: caught."""
    choices, fetches = m.ZkWebOnlyChoice.__table__, m.ZkEnvelopeFetch.__table__
    assert [c.name for c in choices.primary_key.columns] == ["user_id"]
    assert not choices.c.first_fetch_at.nullable and choices.c.web_only_chosen_at.nullable
    assert "chosen_at" not in choices.c and "first_fetch_at" not in fetches.c
    joined = "\n".join(api.PQ_KEY_WRAPS_DDL)
    assert "RENAME COLUMN chosen_at TO web_only_chosen_at" in joined
    assert joined.index("SELECT user_id, min(first_fetch_at) FROM zk_envelope_fetches") < joined.index(
        "ALTER TABLE zk_envelope_fetches DROP COLUMN first_fetch_at"), "the earliest record kept before it goes"


def test_the_start_adds_each_check_of_the_last_shape_where_it_is_missing():
    """On tables an earlier build of this release made: the four suite columns become integers and the checks of
    their range replace the checks of their sign; the subject types, the retirement times, the hash and the member
    rows' labels are added only where missing, in the words of the models. Mutations: a check not added, or added
    in other words: caught."""
    joined = "\n".join(api.PQ_KEY_WRAPS_DDL)
    names = {"user_key_components": ("ck_user_key_component_suite_range", "ck_user_key_component_retired"),
             "user_key_generations": ("ck_user_key_generation_suite_range",),
             "vault_team_key_components": ("ck_vault_team_key_component_suite_range",
                                           "ck_vault_team_key_component_retired",
                                           "ck_vault_team_key_component_generation"),
             "key_wraps": ("ck_key_wrap_suite_range", "ck_key_wrap_subject_type", "ck_key_wrap_link_subject",
                           "ck_key_wrap_team_vault", "ck_key_wrap_kept_kind"),
             "vault_member_keys": ("ck_vault_member_key_v2_label",),
             "vault_member_index_keys": ("ck_vault_member_index_key_v2_label",)}
    for table, checks in names.items():
        for name in checks:
            (check,) = [c for c in m.Base.metadata.tables[table].constraints if getattr(c, "name", None) == name]
            assert (f"NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = '{name}'\n"
                    f"                 AND conrelid = '{table}'::regclass)") in joined, name
            assert f"ADD CONSTRAINT {name}\n      CHECK ({check.sqltext});" in joined, name
    for table, column in (("user_key_components", "key_suite_id"), ("user_key_generations", "key_suite_id"),
                          ("vault_team_key_components", "key_suite_id"), ("key_wraps", "wrap_suite_id")):
        assert f"ALTER TABLE {table} ALTER COLUMN {column} TYPE INTEGER;" in joined, table
    for table, old in (("user_key_components", "ck_user_key_component_suite"),
                       ("user_key_generations", "ck_user_key_generation_suite"),
                       ("vault_team_key_components", "ck_vault_team_key_component_suite")):
        assert f"ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {old}" in api.PQ_KEY_WRAPS_DDL, old
    assert ("ALTER TABLE key_wraps ADD COLUMN IF NOT EXISTS blob_sha256 VARCHAR(64) NOT NULL GENERATED ALWAYS AS "
            f"({m.KEY_WRAP_BLOB_SHA256}) STORED") in api.PQ_KEY_WRAPS_DDL
    # The first build of the wraps had no kept rows; the next kept only a link token at epoch 0.
    assert joined.index("ADD COLUMN IF NOT EXISTS kept_at TIMESTAMP WITHOUT TIME ZONE") < joined.index(
        "ADD CONSTRAINT ck_key_wrap_kept_kind") < joined.index("CREATE INDEX IF NOT EXISTS idx_key_wrap_kept")
    assert "ALTER TABLE key_wraps DROP CONSTRAINT IF EXISTS ck_key_wrap_link_epoch" in api.PQ_KEY_WRAPS_DDL


# --------------------------------------------------------------------------- a wrap's place, its component's status

# A row of each kind and the side its component is on; the same place twice is refused by that side's key.
PLACES = {
    "direct": (lambda w: {}, "user"),
    "team": (lambda w: {**_team_row(w), "wrap_suite_id": 0x0213}, "team"),
    "teampriv": (lambda w: {"kind": "teampriv", "wrap_suite_id": 0x0223}, "user"),
    "index": (lambda w: {"kind": "index"}, "user"),
    "linktoken": (lambda w: {"kind": "linktoken", "subject_type": "file-link", "subject_id": w.link,
                             "vault_id": None, "epoch": 0, "link_token_sha256": "0" * 64, "wrap_suite_id": 0x0242},
                  "user"),
}


@pytest.mark.parametrize("name", sorted(PLACES))
def test_the_same_place_again_is_refused_and_another_suite_or_epoch_is_taken(make, name):
    """For each kind: the same wrap's place twice is refused by the unique key of its component's side, and the
    same place under another suite, or (but for a link token, at epoch 0 only) another epoch, is one more row.
    Mutations: either side's key gone, or a column taken out of it: caught."""
    db = make()
    w = _kinds(db)
    values, side = PLACES[name]
    row = values(w)
    _wrap(db, w.vault, w.comp, **row)
    db.commit()
    with pytest.raises(IntegrityError, match=rf"UNIQUE.*key_wraps\.recipient_{side}_component_id"):
        _wrap(db, w.vault, w.comp, **row)
    db.rollback()
    _wrap(db, w.vault, w.comp, **{**row, "wrap_suite_id": row.get("wrap_suite_id", 0x0204) + 0x100})
    if name != "linktoken":
        _wrap(db, w.vault, w.comp, **{**row, "epoch": 2})
    db.commit()
    assert db.query(m.KeyWrap).count() == (2 if name == "linktoken" else 3)


@pytest.fixture
def with_foreign_keys():
    """One connection to a kept database with SQLite's foreign keys on (they are off in the other tests), and a
    session on it; switched off again before the connection goes back."""
    from sqlalchemy.orm import Session
    from _kept_db import kept_database
    with kept_database() as (_factory, engine):
        connection = engine.connect()
        connection.exec_driver_sql("PRAGMA foreign_keys = ON")
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
        connection.commit()                      # the session begins and commits transactions of its own
        db = Session(bind=connection)
        try:
            yield db
        finally:
            db.close()
            connection.rollback()
            connection.exec_driver_sql("PRAGMA foreign_keys = OFF")
            connection.close()


def test_a_wrap_is_sealed_only_to_an_active_component_and_a_component_with_rows_is_not_retired(with_foreign_keys):
    """With SQLite's foreign keys on, as PostgreSQL always has them: a row sealed to a person's waiting component is
    refused; one sealed to an active component is stored, and that component's retirement is refused while the row
    is there, but goes through once the row is deleted first (a reset), or when the row is kept (its last form), and
    a kept row may be sealed to a component already retired. A team component with a row is neither deleted nor
    retired, nor is a row sealed to a retired one. The vault's and the account's deletion still take every row.
    Mutations: either status foreign key gone, or the team's cascading: caught."""
    db = with_foreign_keys
    ada, bob = _person(db), _person(db, "bob")
    vault = _vault(db, ada)
    waiting = _component(db, ada, status="pending-pop", generation=2)
    with pytest.raises(IntegrityError, match="FOREIGN KEY"):
        _wrap(db, vault, waiting)
    db.rollback()
    ada, bob = _person(db), _person(db, "bob")
    vault = _vault(db, ada)
    comp = _component(db, ada)
    wrap = _wrap(db, vault, comp)
    db.commit()
    comp.status, comp.retired_at = "retired", NOW
    with pytest.raises(IntegrityError, match="FOREIGN KEY"):
        db.commit()
    db.rollback()
    db.delete(wrap)
    db.flush()
    comp.status, comp.retired_at = "retired", NOW
    db.commit()
    newer = _component(db, ada, generation=2)
    kept = _wrap(db, vault, newer, epoch=2)
    db.commit()
    kept.kept_at = NOW
    db.flush()
    newer.status, newer.retired_at = "retired", NOW
    db.commit()
    assert kept.recipient_user_component_state is None
    _wrap(db, vault, comp, epoch=3, kept_at=NOW)
    db.commit()
    team = _team_component(db, vault)
    team_row = _wrap(db, vault, comp, **{**_team_row(SimpleNamespace(vault=vault, team=team)), "epoch": 1})
    db.commit()
    assert team_row.recipient_team_component_state == "active" and team_row.recipient_user_component_state is None
    db.delete(team)
    with pytest.raises(IntegrityError, match="FOREIGN KEY"):
        db.commit()
    db.rollback()
    team.status, team.retired_at = "retired", NOW
    with pytest.raises(IntegrityError, match="FOREIGN KEY"):
        db.commit()
    db.rollback()
    db.delete(team_row)
    db.flush()
    team.status, team.retired_at = "retired", NOW
    db.commit()
    with pytest.raises(IntegrityError, match="FOREIGN KEY"):
        _wrap(db, vault, comp, **{**_team_row(SimpleNamespace(vault=vault, team=team)), "epoch": 2})
    db.rollback()
    held = _component(db, bob)
    _wrap(db, vault, held)
    db.commit()
    db.query(m.User).filter_by(id=bob.id).delete()
    db.commit()
    assert db.query(m.KeyWrap).filter_by(recipient_id=bob.id).count() == 0
    live = _team_component(db, vault, generation=2)
    _wrap(db, vault, comp, **{**_team_row(SimpleNamespace(vault=vault, team=live)), "epoch": 4})
    db.commit()
    db.query(m.Vault).filter_by(id=vault.id).delete()
    db.commit()
    assert db.query(m.KeyWrap).count() == 0 and db.query(m.VaultTeamKeyComponent).count() == 0


def test_a_lapsed_report_keeps_its_state_and_the_next_report_writes_that_row_again(make):
    """A report whose holding ended has lapsed, but its state stays `open`: lapsing is read, never stored. So the
    same reporter's next report on the same row is refused as a second row by the unique index on reporter and wrap,
    and is made by writing the lapsed one again, which then stands. Mutations: the index gone, or its condition
    taking the state out: caught."""
    from datetime import timedelta
    from app.core import key_wrap_reports as kwr
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    vault = _vault(db, ada)
    _joined(db, vault, bob, NOW)
    held = _member_key(db, vault, bob)
    component = _component(db, bob)
    wrap = _wrap(db, vault, component)
    first = m.KeyWrapReport(wrap_id=wrap.id, vault_id=vault.id, reporter_id=bob.id, wrap_sha256="0" * 64,
                            state="open", reported_at=NOW + timedelta(hours=1), reporter_key_row_id=held.id,
                            reporter_key_row_activation=held.activation_count, reporter_component_id=component.id)
    db.add(first)
    db.commit()
    held.is_active = False
    db.commit()
    held.is_active = True
    db.commit()
    assert first.state == "open" and not kwr.stands(db, first), "lapsed, and still open"
    db.add(m.KeyWrapReport(wrap_id=wrap.id, vault_id=vault.id, reporter_id=bob.id, wrap_sha256="1" * 64,
                           state="open", reported_at=NOW + timedelta(hours=2), reporter_key_row_id=held.id,
                           reporter_key_row_activation=held.activation_count, reporter_component_id=component.id))
    with pytest.raises(IntegrityError, match="UNIQUE"):
        db.commit()
    db.rollback()
    first.wrap_sha256, first.reported_at = "1" * 64, NOW + timedelta(hours=2)
    first.reporter_key_row_activation = held.activation_count
    db.commit()
    assert kwr.stands(db, first)
    assert db.query(m.KeyWrapReport).filter_by(reporter_id=bob.id).count() == 1


def test_the_start_adds_the_keys_of_a_wraps_place_and_status_and_drops_the_old_ones_after():
    """On tables an earlier build of this release made: the two status columns are added as the models work them
    out; the two keys of a wrap's place, the two unique keys with the status and the two foreign keys over them are
    added only where missing; then the former keys go, each under its own name (the key over both component
    columns, the team component's own foreign keys, and the unique key they named), after the keys that replace
    them. Mutations: a former key not dropped, or dropped before its replacement is added: caught."""
    joined = "\n".join(api.PQ_KEY_WRAPS_DDL)
    flat = " ".join(joined.split())
    for side, expression in (("user", m.KEY_WRAP_USER_COMPONENT_STATE), ("team", m.KEY_WRAP_TEAM_COMPONENT_STATE)):
        assert (f"ALTER TABLE key_wraps ADD COLUMN IF NOT EXISTS recipient_{side}_component_state VARCHAR(16) "
                f"GENERATED ALWAYS AS ({expression}) STORED") in api.PQ_KEY_WRAPS_DDL, side
    for table, name in (("key_wraps", "uq_key_wrap_place_user"), ("key_wraps", "uq_key_wrap_place_team"),
                        ("user_key_components", "uq_user_key_component_state"),
                        ("vault_team_key_components", "uq_vault_team_key_component_state")):
        (unique,) = [c for c in m.Base.metadata.tables[table].constraints if getattr(c, "name", None) == name]
        assert (f"NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = '{name}'\n"
                f"                 AND conrelid = '{table}'::regclass)") in joined, name
        assert (f"ADD CONSTRAINT {name} UNIQUE ({', '.join(c.name for c in unique.columns)});") in flat, name
    dropped = [("key_wraps", "uq_key_wrap", "uq_key_wrap_place_team"),
               ("key_wraps", "fk_key_wrap_team_component_vault", "fk_key_wrap_team_component_state"),
               ("key_wraps", "key_wraps_recipient_team_component_id_fkey", "fk_key_wrap_team_component_state"),
               ("vault_team_key_components", "uq_vault_team_key_component_vault", "fk_key_wrap_team_component_state")]
    for table, old, new in dropped:
        statement = f"ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {old}"
        assert statement in api.PQ_KEY_WRAPS_DDL, old
        assert flat.index(f"ADD CONSTRAINT {new} ") < flat.index(statement), old
    ddl = list(api.PQ_KEY_WRAPS_DDL)
    assert ddl.index("ALTER TABLE key_wraps DROP CONSTRAINT IF EXISTS fk_key_wrap_team_component_vault") < ddl.index(
        "ALTER TABLE vault_team_key_components DROP CONSTRAINT IF EXISTS uq_vault_team_key_component_vault"), \
        "the foreign key goes before the unique key it names"
    for name in ("uq_key_wrap", "fk_key_wrap_team_component_vault", "uq_vault_team_key_component_vault"):
        assert f"ADD CONSTRAINT {name} " not in flat, name
