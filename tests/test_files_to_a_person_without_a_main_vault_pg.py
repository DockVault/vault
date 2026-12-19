"""Several files sent at once to a person who has no main vault yet, each delivered by a worker of its own, on a real
PostgreSQL in a throwaway container (docker; app/core/default_vault.py ensure, app/core/chat.py _deliver_one).

Each delivery makes the main vault when there is none, in the person's turn. The vault, its Shared folder and the
record that marks the folder are written in one transaction, so whoever waited for the turn finds all of them. The
folder used to have a commit of its own, which ended the turn: a second delivery then found the folder without its
record, added the record too, and one of the two failed on uq_system_folder_vault_role, the file never delivered.

Each side runs in a thread with a connection of its own, held at a commit of the first."""
import threading
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_deleting_an_account_as_its_main_vault_is_made_pg import (  # noqa: E402,F401
    NOTHING, _deletion, _left, _waits_for_the_vault_turn, pg_url, two)
from app.core import default_vault  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit


class _Need(threading.Thread):
    """One need of cy's main vault: ensure, as a delivery or the first page calls it. ``hold`` ("before_commit" or
    "after_commit", and which commit) stops it there until ``go`` is set."""

    def __init__(self, two, hold=None):  # noqa: F811
        super().__init__(daemon=True)
        self.two, self.hold, self.outcome = two, hold, None
        self.held, self.go, self.commits = threading.Event(), threading.Event(), 0

    def run(self):
        engine = create_engine(self.two.url)
        db = sessionmaker(bind=engine)()
        when, which = self.hold or ("before_commit", 0)

        @event.listens_for(db, when)
        def stop(_session):
            self.commits += 1
            if self.commits == which:
                self.held.set()
                assert self.go.wait(60), "never let go"
        try:
            self.outcome = ("ok", default_vault.ensure(db, db.get(m.User, self.two.cy)))
        except default_vault.Unavailable as why:
            self.outcome = (why.reason, None)
        except Exception as failed:  # noqa: BLE001 -- what the test is about
            self.outcome = ("failed", f"{type(failed).__name__}: {str(failed)[:300]}")
        finally:
            self.held.set()             # it ended without coming to that commit: there is nothing to hold it at
            db.close()
            engine.dispose()


def _made(two) -> SimpleNamespace:  # noqa: F811
    """What stands for cy, as another connection sees it."""
    with two.engine.connect() as c:
        rows = {name: c.execute(text(sql), {"i": two.cy}).fetchall() for name, sql in {
            "vaults": "SELECT id FROM vaults WHERE owner_id = :i",
            "main": "SELECT vault_id FROM default_vaults WHERE user_id = :i",
            "folders": "SELECT f.id FROM folders f JOIN vaults v ON v.id = f.vault_id WHERE v.owner_id = :i",
            "marked": "SELECT s.folder_id FROM system_folders s JOIN vaults v ON v.id = s.vault_id "
                      "WHERE v.owner_id = :i"}.items()}
    return SimpleNamespace(**{name: [r[0] for r in found] for name, found in rows.items()})


def _one_of_each(two, *needs):  # noqa: F811
    stands = _made(two)
    assert len(stands.vaults) == len(stands.folders) == 1, vars(stands)
    assert stands.main == stands.vaults and stands.marked == stands.folders, vars(stands)
    for need in needs:
        assert need.outcome[0] == "ok", need.outcome
        assert (need.outcome[1].vault_id, need.outcome[1].shared_folder_id) == (stands.vaults[0], stands.marked[0])


@pytest.mark.docker
def test_a_second_delivery_waits_for_the_first_and_finds_the_vault_and_its_folder(two):  # noqa: F811
    """The first held before its first commit, everything it writes uncommitted. Mutation: the turn taken out of
    ensure: the second does not wait, caught."""
    first, second = _Need(two, ("before_commit", 1)), _Need(two)
    first.start()
    assert first.held.wait(60) and first.is_alive(), first.outcome
    second.start()
    waited = _waits_for_the_vault_turn(two.url, second)
    first.go.set()
    first.join(60)
    second.join(60)
    assert waited, "the second did not wait for the first"
    _one_of_each(two, first, second)


@pytest.mark.docker
@pytest.mark.parametrize("which", [1, 2], ids=["first commit", "second commit"])
def test_a_delivery_between_two_commits_of_another_finds_no_half_made_main_vault(two, which):  # noqa: F811
    """The first held just after a commit, which ended its turn; the second runs to its end meanwhile. At each commit
    the main vault stands whole. Mutation: a commit between the vault and its folder, or between the folder and its
    record: found half made at that commit, caught."""
    first, second = _Need(two, ("after_commit", which)), _Need(two)
    first.start()
    assert first.held.wait(60)
    stands = _made(two)
    assert len(stands.main) == len(stands.folders) == len(stands.marked) == 1, ("half made", vars(stands))
    second.start()
    second.join(60)
    first.go.set()
    first.join(60)
    _one_of_each(two, first, second)


@pytest.mark.docker
@pytest.mark.parametrize("who", ["administrator", "host"])
def test_an_account_deleted_just_after_its_main_vault_was_made_takes_it_along(two, who):  # noqa: F811
    """The making held just after its commit while the whole deletion runs: it is told the account is gone, and
    nothing is left."""
    making, deleting = _Need(two, ("after_commit", 1)), _deletion(two, who)
    making.start()
    assert making.held.wait(60) and making.is_alive(), making.outcome
    deleting.start()
    deleting.join(60)
    making.go.set()
    making.join(60)
    assert deleting.outcome[0] == "ok", deleting.outcome
    assert making.outcome == (default_vault.GONE, None), making.outcome
    assert _left(two) == NOTHING


def _without_its_folder(two, record_only):  # noqa: F811
    """cy's main vault as a making cut off halfway left it: no Shared folder, or the folder without its record."""
    made = _Need(two)
    made.start()
    made.join(60)
    assert made.outcome[0] == "ok", made.outcome
    with two.engine.begin() as c:
        c.execute(text("DELETE FROM system_folders WHERE vault_id = :v"), {"v": made.outcome[1].vault_id})
        if not record_only:
            c.execute(text("DELETE FROM folders WHERE vault_id = :v"), {"v": made.outcome[1].vault_id})


@pytest.mark.docker
@pytest.mark.parametrize("record_only", [False, True], ids=["no folder", "a folder without its record"])
def test_a_main_vault_cut_off_halfway_is_completed_once(two, record_only):  # noqa: F811
    """Two needs at once complete it one after the other. Mutation: the turn at the person's vaults taken out of the
    completing: the second does not wait for it, caught."""
    _without_its_folder(two, record_only)
    first, second = _Need(two, ("before_commit", 1)), _Need(two)
    first.start()
    assert first.held.wait(60) and first.is_alive(), first.outcome
    second.start()
    waited = _waits_for_the_vault_turn(two.url, second)
    first.go.set()
    first.join(60)
    second.join(60)
    assert waited, "the second did not wait for the first"
    _one_of_each(two, first, second)


@pytest.mark.docker
def test_a_main_vault_being_completed_as_the_account_is_deleted_goes_with_it(two):  # noqa: F811
    """The completing held before its commit: the deletion waits for it, then takes the vault and the folder along."""
    _without_its_folder(two, False)
    completing, deleting = _Need(two, ("before_commit", 1)), _deletion(two, "host")
    completing.start()
    assert completing.held.wait(60) and completing.is_alive(), completing.outcome
    deleting.start()
    waited = _waits_for_the_vault_turn(two.url, deleting)
    completing.go.set()
    deleting.join(60)
    completing.join(60)
    assert waited and deleting.outcome[0] == "ok", (waited, deleting.outcome)
    assert completing.outcome[0] in ("ok", default_vault.GONE), completing.outcome
    assert _left(two) == NOTHING
