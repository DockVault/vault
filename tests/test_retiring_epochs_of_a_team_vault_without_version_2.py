"""Retiring a hierarchical vault's old epochs (POST /ecc/vaults/{id}/retire-version, app/api/ecc_router.py
retire_dek_versions) keeps every team generation an epoch still in use needs, read from the version-2 team key and
from the version-3 team rows alike. Offline, on a throwaway SQLite database.

The generation a surviving epoch needs was read from the vault's version-2 team key alone. A vault whose epochs have
none (an empty team_key: every epoch's key sealed only to a version-3 team component) then had the current
generation as its floor, and the member rows of every earlier generation went, though the vault's name was still
sealed under an epoch of one of them.
"""
import inspect
import uuid

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import ecc_router as E  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.key_wrap_algorithms import TEAMPRIV_ALGO_NONE  # noqa: E402

pytestmark = pytest.mark.unit

RETIRE = inspect.unwrap(E.retire_dek_versions)
HYBRID = 0x0102
BLOB = "AAAA"


@pytest.fixture
def make(monkeypatch):
    from _kept_db import kept_database
    monkeypatch.setattr(E, "_ecc_rate_limit", lambda *a, **k: None)
    monkeypatch.setattr(E, "_audit_zk", lambda *a, **k: None)
    with kept_database() as (factory, _engine):
        yield factory


def _vault_sealed_only_in_version_3(db, name_epoch):
    """A hierarchical vault at epoch 2 and generation 2, its vault name sealed at ``name_epoch``, no version-2 team
    key: epoch 1's key sealed to generation 1's team component, epoch 2's to generation 2's. Its owner holds a
    member row of each generation with no version-2 wrap. Returns (vault id, owner)."""
    owner = m.User(id=uuid.uuid4(), username="own-" + uuid.uuid4().hex[:8], password_hash="x",
                   role=m.RoleEnum.USER, is_active=True)
    db.add(owner)
    db.flush()
    vault = m.Vault(id=uuid.uuid4(), name="v", owner_id=owner.id, type="zero_knowledge",
                    key_wrapping_mode="hierarchical", team_key=None, team_key_version=2, dek_version=2,
                    enc_name="sealed", name_key_version=name_epoch)
    db.add(vault)
    db.flush()
    for generation in (1, 2):
        team = m.VaultTeamKeyComponent(vault_id=vault.id, team_generation=generation, role="wrap",
                                       key_suite_id=HYBRID, public_key=f"t{generation}", fingerprint="b" * 96,
                                       status="active")
        db.add(team)
        db.flush()
        db.add(m.KeyWrap(kind="team", subject_type="vault", subject_id=vault.id, vault_id=vault.id,
                         recipient_type="team", recipient_id=vault.id, recipient_team_component_id=team.id,
                         epoch=generation, wrap_suite_id=0x0204, blob=BLOB))
        db.add(m.VaultMemberKey(vault_id=vault.id, user_id=owner.id, encrypted_dek=None, ephemeral_public_key=None,
                                wrapping_algorithm=TEAMPRIV_ALGO_NONE, key_version=generation, is_active=True))
    db.commit()
    return vault.id, owner.id


def _retire(make, vault_id, owner_id):
    db = make()
    try:
        # The id as a UUID: SQLite binds no UUID from its text, as PostgreSQL does.
        return run_coroutine(RETIRE(vault_id=vault_id, current_user=db.get(m.User, owner_id), db=db))
    finally:
        db.close()


def _generations_left(make, vault_id):
    db = make()
    try:
        return sorted(k for (k,) in db.query(m.VaultMemberKey.key_version).filter(
            m.VaultMemberKey.vault_id == vault_id))
    finally:
        db.close()


def test_a_generation_an_epoch_in_use_is_sealed_to_keeps_its_member_rows(make):
    """The vault's name is sealed at epoch 1, whose key only generation 1's team component holds: generation 1's
    member rows stay. Mutation: the version-3 team rows not read (the floor the current generation): caught,
    generation 1's row is deleted and the answer says it retired below 2."""
    db = make()
    vault_id, owner_id = _vault_sealed_only_in_version_3(db, name_epoch=1)
    db.close()
    answer = _retire(make, vault_id, owner_id)
    assert (answer["retired_dek_below"], answer["retired_team_below"], answer["rows_deleted"]) == (1, 1, 0), answer
    assert _generations_left(make, vault_id) == [1, 2]


def test_a_generation_no_epoch_in_use_is_sealed_to_still_goes(make):
    """The control: with everything at epoch 2, epoch 1 retires, and generation 1, which only epoch 1 was sealed
    to, goes with it."""
    db = make()
    vault_id, owner_id = _vault_sealed_only_in_version_3(db, name_epoch=2)
    db.close()
    answer = _retire(make, vault_id, owner_id)
    assert (answer["retired_dek_below"], answer["retired_team_below"], answer["rows_deleted"]) == (2, 2, 1), answer
    assert _generations_left(make, vault_id) == [2]
