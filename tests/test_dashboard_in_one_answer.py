"""The dashboard's numbers and rows come in one answer, GET /api/dashboard/mine (app/api/dashboard_api.py), and each
says what the same person's list says: the page no longer loads the lists for it.

Run on the house's SQLite world, where the shares addressed to a person cannot be found (PostgreSQL's JSONB): that one
part is held against its list in tests/test_lists_constant_pg.py, and here stands for a part that cannot be read.
"""
import uuid

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _dashboard_checks as checks  # noqa: E402
import _lists_world as lw  # noqa: E402
from _async_run import run_coroutine  # noqa: E402
from test_host_accounts import world  # noqa: E402,F401
from test_lists_constant import deployment  # noqa: E402,F401

from app.api import dashboard_api  # noqa: E402
from app.core import models as m, surfaces  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def filled(deployment):  # noqa: F811
    deployment.grow(6)
    deployment.me = deployment.people[0]
    checks.fill(deployment, deployment.me)
    checks.upload_links_on(deployment)
    return deployment


@pytest.fixture
def asked_as(filled):
    """The answer for a session with what is said of it: a temporary credential's, or one on another surface."""
    made = []

    def ask(who, **session):
        db = sessionmaker(bind=filled.request_engine)()
        made.append(db)
        user = db.get(m.User, who)
        for name, value in session.items():
            setattr(user, name, value)
        return run_coroutine(dashboard_api.get_my_dashboard(part=None, current_user=user, db=db))
    yield ask
    for db in made:
        db.close()


def test_every_number_and_row_is_what_the_persons_own_list_says(filled):
    mine = checks.plain(checks.get(filled, filled.me, checks.PATH))
    assert set(mine) == checks.EVERYBODYS
    assert mine.pop("shared_with_me") is None, "not known here (the docstring), and said so"
    lists = checks.from_the_lists(filled, filled.me, shared_too=False)
    assert mine == lists
    # And there was enough of each for a lane to end, and something of it that must not count.
    assert {len(lists[part]) for part in lists if part.startswith("expiring_")} == {checks.ROWS}
    assert len(lists["files_waiting"]) == checks.ROWS and lists["temporary_credentials_active"] == 1
    assert [len(lists["vaults"][lane]) for lane in ("favourites", "recent")] == [checks.ROWS] * 2
    assert lists["vaults"]["recent"][0]["last_viewed_at"] and lists["vaults"]["recent"][0]["type"] == "zero_knowledge"


def test_an_administrators_numbers_are_those_of_the_administrators_lists(filled):
    mine = checks.plain(checks.get(filled, filled.admin, checks.PATH))
    assert set(mine) == checks.EVERYBODYS | checks.ADMINISTRATORS
    del mine["shared_with_me"]
    lists = checks.from_the_lists(filled, filled.admin, administrator=True, shared_too=False)
    assert mine == lists
    assert lists["credential_changes"] == 2 and lists["users"] == 8 and lists["invitations_pending"] == 6


def test_the_administrators_numbers_are_not_told_where_the_administration_is_not_served(filled, asked_as, monkeypatch):
    monkeypatch.setattr(surfaces, "current_surface", lambda: surfaces.USER)
    mine = asked_as(filled.admin)
    assert set(mine) == checks.EVERYBODYS
    assert mine["temporary_credentials_active"] == 0, "the administrator's own, as on that surface's list"


def test_a_temporary_credential_is_told_nothing_of_the_accounts_own_things(filled, asked_as):
    """An administrator's too: its vaults and what it made itself, and never when the account opened a vault."""
    one = filled.people[0]
    with filled.engine.begin() as c:
        vault = c.execute(sa.select(filled.tables["vaults"].c.id).where(
            filled.tables["vaults"].c.name == "Opened 3")).scalar()
    for who in (one, filled.admin):
        mine = asked_as(who, _is_temp_session=True, _temp_cred_id=uuid.uuid4())
        assert set(mine) <= {"vaults", "temporary_credentials_active"}, set(mine)
        assert mine.get("temporary_credentials_active", 0) == 0
    seen = asked_as(one, _is_temp_session=True, _temp_cred_id=uuid.uuid4(), _temp_scope={"pages": ["vaults"]},
                    _temp_vault_mode="selected", _temp_vault_caps={str(vault): ["see_files"]},
                    _temp_vault_scope={str(vault): {"files": [], "folders": []}})["vaults"]
    assert [row["name"] for row in seen["recent"]] == ["Opened 3"] and seen["count"] == 1
    assert seen["bytes"] == 0, "how much a vault holds is not told to one that sees a part of it"
    assert seen["recent"][0]["last_viewed_at"] is None


def test_a_part_that_cannot_be_read_is_not_known_and_takes_no_other_with_it(filled, monkeypatch, caplog):
    def fails(_db, _user):
        raise RuntimeError("a name that must not be written down")
    broken = ("vaults", "expiring_shares")
    monkeypatch.setattr(dashboard_api, "_PARTS", tuple(
        (name, may, fails if name in broken else read) for name, may, read in dashboard_api._PARTS))
    mine = checks.get(filled, filled.me, checks.PATH)
    assert mine["vaults"] is None and mine["expiring_shares"] is None
    assert len(mine["expiring_public_links"]) == checks.ROWS
    assert "expiring_shares" in caplog.text and "must not be written" not in caplog.text


def test_what_is_switched_off_is_left_out(filled, monkeypatch):
    from app.core import deployment_profile
    monkeypatch.setattr(dashboard_api.receiver_policy, "public_receivers_enabled", lambda _settings: False)
    monkeypatch.setattr(deployment_profile, "temporary_credentials_offered", lambda *_a: False)
    mine = checks.get(filled, filled.me, checks.PATH)
    assert set(mine) == checks.EVERYBODYS - {"expiring_upload_links", "files_waiting", "temporary_credentials_active"}


def test_somebody_from_outside_without_vaults_is_told_of_none(filled, asked_as):
    with filled.engine.begin() as c:
        eve = filled._user(c, "eve", role=m.RoleEnum.EXTERNAL)
    mine = asked_as(eve)
    assert "vaults" not in mine and "temporary_credentials_active" not in mine and mine["expiring_shares"] == []


def test_one_part_is_read_alone_and_no_other_name_is_taken(filled):
    assert checks.get(filled, filled.me, checks.PATH, b"part=shared_with_me") == {"shared_with_me": None}
    assert lw.answer(filled, filled.me, "GET", checks.PATH, b"part=users")[0] == 422


def test_the_answer_stays_small_however_much_there_is(filled):
    """The page's own words for it: twenty times the vaults, the same answer."""
    def size():
        return len(lw.answer(filled, filled.me, "GET", checks.PATH)[2])
    before = size()
    with filled.engine.begin() as c:
        for i in range(160):
            filled._vault(c, filled.me, f"More {i}")
    assert size() <= before + 20 and size() < 12000
