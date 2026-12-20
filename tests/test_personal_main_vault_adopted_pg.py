"""Two needs at once of the main vault of a person whose one vault is taken as it (the personal profile), on a real
PostgreSQL in a throwaway container (docker; app/core/default_vault.py adopt).

The taking runs in the order and under the turns a new main vault is made in: the person's turn at their vaults, their
account read again, their turn at their main vault, the main vault looked for again, the vault chosen, then its record,
its Shared folder and that folder's record, in one commit. So whoever waited for the turns finds all of it, and the
vault is taken once, with one Shared folder; neither makes a second vault. Each side runs in a thread with a connection
of its own, held at a commit of the first (tests/test_files_to_a_person_without_a_main_vault_pg.py's _Need).
"""
import pytest
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_files_to_a_person_without_a_main_vault_pg import _Need, _made  # noqa: E402
from test_deleting_an_account_as_its_main_vault_is_made_pg import (  # noqa: E402,F401
    _waits_for_the_vault_turn, pg_url, two)
from app.core import deployment_profile  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.services.vault_service import VaultService  # noqa: E402

pytestmark = pytest.mark.unit
GIB = 1024 ** 3


@pytest.fixture
def one_vault(two, monkeypatch):  # noqa: F811
    """cy under the personal profile, owning one vault of her own: the one to take."""
    monkeypatch.setattr(settings, "deployment_profile", deployment_profile.PERSONAL)
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    db = sessionmaker(bind=two.engine)()
    try:
        vault = VaultService(db, PermissionService(db)).create_vault(
            name="Mine", owner=db.get(m.User, two.cy), vault_type="standard", size_limit=GIB // 2)
        two.own = vault.id
    finally:
        db.close()
    return two


def _taken_once(two, *needs):  # noqa: F811
    stands = _made(two)
    assert stands.vaults == [two.own] and stands.main == [two.own], vars(stands)
    assert len(stands.folders) == len(stands.marked) == 1 and stands.marked == stands.folders, vars(stands)
    with two.engine.connect() as c:
        size = c.execute(text("SELECT size_limit FROM vaults WHERE id = :v"), {"v": two.own}).scalar()
        taken = c.execute(text("SELECT count(*) FROM audit_logs WHERE action = 'default_vault_taken' "
                               "AND resource_id = :v"), {"v": str(two.own)}).scalar()
    assert size == GIB, "the vault taken is the storage limit's size"
    assert taken == 1, "recorded once, by the one that took it"
    for need in needs:
        assert need.outcome[0] == "ok", need.outcome
        assert (need.outcome[1].vault_id, need.outcome[1].shared_folder_id) == (two.own, stands.marked[0])


@pytest.mark.docker
def test_a_second_need_waits_for_the_first_taking_and_finds_it_taken(one_vault):
    """The first held before its commit, everything it wrote uncommitted. Mutation: the turn at the person's vaults
    taken out of the taking: the second does not wait, caught (and a second Shared folder, or the same vault marked
    twice, follows)."""
    first, second = _Need(one_vault, ("before_commit", 1)), _Need(one_vault)
    first.start()
    assert first.held.wait(60) and first.is_alive(), first.outcome
    second.start()
    waited = _waits_for_the_vault_turn(one_vault.url, second)
    first.go.set()
    first.join(60)
    second.join(60)
    assert waited, "the second did not wait for the first"
    _taken_once(one_vault, first, second)


@pytest.mark.docker
def test_a_need_after_the_first_taking_committed_finds_it_whole(one_vault):
    """The other order: the first held just after its commit; the second runs to its end meanwhile and finds the vault
    taken whole. Mutation: a commit between the record and the folder: found half taken at that commit, caught."""
    first, second = _Need(one_vault, ("after_commit", 1)), _Need(one_vault)
    first.start()
    assert first.held.wait(60)
    stands = _made(one_vault)
    assert stands.main == [one_vault.own] and len(stands.folders) == len(stands.marked) == 1, ("half taken",
                                                                                               vars(stands))
    second.start()
    second.join(60)
    first.go.set()
    first.join(60)
    _taken_once(one_vault, first, second)
