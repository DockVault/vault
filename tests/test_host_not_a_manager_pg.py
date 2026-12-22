"""--not-a-manager is judged under the account's own lock (app/core/host_accounts.py refuse_a_manager), and what became
of an invitation is kept as long as its account, on a real PostgreSQL in a throwaway container (docker).

  * a right to manage people given first, written and not yet committed when the host's change starts: the change
    waits for it, then reads it and is refused, with nothing changed. Read without the lock, the account looked like
    an ordinary person's and was changed;
  * the host's change first, the account judged and nothing written yet, when an administrator gives the right: the
    grant waits until the change is committed;
  * the pruner's conditions keep an accepted invitation that was made from the host while its account exists.

Each side runs in a thread with a connection of its own. tests/test_host_accounts_by_id.py and
tests/test_host_invitations_by_id.py cover the rest offline.
"""
import secrets
import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_deleting_an_account_as_its_main_vault_is_made_pg import _Gate, _Side  # noqa: E402
from test_deleting_an_account_in_a_case_pg import _person, pg_url  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.core import account_limits, endpoint_permissions, host_accounts, settings_registry  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import working_records  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def two(pg_url, tmp_path, monkeypatch):  # noqa: F811
    """root, an administrator, and cy, an ordinary person."""
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path / "storage"))
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.9")
    monkeypatch.setattr(api, "_notify_account_change", lambda *a, **k: None)
    monkeypatch.setattr(api, "_guarded_publish_force", lambda *a, **k: True)
    tag = secrets.token_hex(3)
    engine = create_engine(pg_url)
    with engine.begin() as c:
        root, cy = _person(c, "root-" + tag, "ADMIN"), _person(c, "cy-" + tag)
    yield SimpleNamespace(url=pg_url, engine=engine, root=root, cy=cy)
    engine.dispose()


# What each of the four actions does, as the command asks for it with --not-a-manager.
CHANGES = {
    "suspend": lambda db, user: host_accounts.set_active(db, api, user, False, not_a_manager=True),
    "delete-person": lambda db, user: host_accounts.delete_person(db, api, user, not_a_manager=True),
    "set-limits": lambda db, user: host_accounts.set_limits(db, user, vaults="2", not_a_manager=True),
    "set-entitlements": lambda db, user: host_accounts.set_entitlements(db, user, public_links="off",
                                                                        not_a_manager=True)}


def _change(two, action):
    return _Side(two.url, lambda db: CHANGES[action](db, db.get(m.User, two.cy)))


def _grant(two):
    """An administrator's grant of the permission to manage people, through the real route."""
    route = api.grant_user_permission
    while hasattr(route, "__wrapped__"):
        route = route.__wrapped__
    return _Side(two.url, lambda db: run_coroutine(route(
        user_id=two.cy, request=api.GrantPermissionRequest(endpoint_group="USER_MANAGE"),
        current_user=db.get(m.User, two.root), db=db, http_request=None))["status"])


def _waits_for_a_lock(two, side, timeout=20) -> bool:
    """True once a connection waits for another's lock; False when ``side`` ended first, or none did."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and side.is_alive():
        with two.engine.connect() as c:
            if c.execute(text("SELECT count(*) FROM pg_locks WHERE NOT granted")).scalar():
                return True
        time.sleep(0.05)
    return False


def _cy(two) -> dict:
    with two.engine.connect() as c:
        row = c.execute(text("SELECT is_active, vault_limit, public_links_entitled FROM users WHERE id = :i"),
                        {"i": two.cy}).mappings().first()
        held = c.execute(text("SELECT count(*) FROM user_endpoint_permissions WHERE user_id = :i AND endpoint_group = "
                              "'USER_MANAGE'"), {"i": two.cy}).scalar()
    return {"account": None if row is None else tuple(row.values()), "manages": bool(held)}


UNTOUCHED = (True, None, None)


@pytest.mark.docker
@pytest.mark.parametrize("action", sorted(CHANGES))
def test_a_right_to_manage_being_given_is_waited_for_and_the_change_refused(two, monkeypatch, action):
    """Mutations: the lock taken out of the grant's route (the change does not wait, or goes through); the lock taken
    out of refuse_a_manager (the change goes through): each caught."""
    gate, give = _Gate(), endpoint_permissions.grant_endpoint_permission
    monkeypatch.setattr(endpoint_permissions, "grant_endpoint_permission",
                        lambda *a, **k: (give(*a, **k), gate())[0])
    granting, changing = _grant(two), _change(two, action)
    granting.start()
    assert gate.reached.wait(60), granting.outcome              # written, not committed
    changing.start()
    waited = _waits_for_a_lock(two, changing)
    gate.open.set()
    granting.join(60)
    changing.join(60)
    assert granting.outcome == ("ok", "success"), granting.outcome
    assert waited, changing.outcome
    assert changing.outcome[0] == "failed" and "manages people or audits here" in changing.outcome[1], changing.outcome
    assert _cy(two) == {"account": UNTOUCHED, "manages": True}


@pytest.mark.docker
@pytest.mark.parametrize("action", sorted(CHANGES))
def test_an_account_being_made_an_administrator_is_waited_for_and_the_change_refused(two, action):
    """The role written and not yet committed. Mutation: the account not read again under the lock: caught."""
    changing = _change(two, action)
    with two.engine.begin() as c:
        c.execute(text("UPDATE users SET role = 'ADMIN' WHERE id = :i"), {"i": two.cy})
        changing.start()
        waited = _waits_for_a_lock(two, changing)
    changing.join(60)
    assert waited, changing.outcome
    assert changing.outcome[0] == "failed" and "manages people or audits here" in changing.outcome[1], changing.outcome
    assert _cy(two)["account"] == UNTOUCHED


@pytest.mark.docker
@pytest.mark.parametrize("action", ["set-entitlements", "set-limits", "suspend"])
def test_a_right_to_manage_given_while_the_change_is_under_way_comes_after_it(two, monkeypatch, action):
    """Mutation: the lock taken out of the grant's route: the right is given in the middle of the change, caught."""
    gate, judged = _Gate(), host_accounts.refuse_a_manager

    def held(db, user, *, locked=True):
        judged(db, user, locked=locked)
        if locked:
            gate()
    monkeypatch.setattr(host_accounts, "refuse_a_manager", held)
    changing, granting = _change(two, action), _grant(two)
    changing.start()
    assert gate.reached.wait(60), changing.outcome              # judged under the lock, nothing written yet
    granting.start()
    waited = _waits_for_a_lock(two, granting)
    during = _cy(two)
    gate.open.set()
    changing.join(60)
    granting.join(60)
    assert waited and during == {"account": UNTOUCHED, "manages": False}, (granting.outcome, during)
    assert changing.outcome[0] == "ok", changing.outcome
    assert granting.outcome == ("ok", "success"), granting.outcome
    after = _cy(two)
    assert after["manages"] is True and after["account"] != UNTOUCHED


@pytest.mark.docker
def test_the_pruner_keeps_an_accepted_invitation_from_the_host_while_its_account_exists(two, monkeypatch):
    """The same rows and conditions as offline, in PostgreSQL's own words (made_by_host is empty in every row an
    earlier release wrote), and the account's deletion clears what keeps it."""
    monkeypatch.setattr(settings_registry, "resolve", lambda key, *a, **k: 30)
    now, ids = datetime.utcnow(), {}
    long_ago = now - timedelta(days=900)
    with two.engine.begin() as c:
        for name, by_host, accepted, account in (("kept", True, long_ago, two.cy), ("unused", True, None, None),
                                                 ("orphan", True, long_ago, None), ("admin", False, long_ago, two.cy),
                                                 ("older", None, long_ago, two.cy)):
            ids[name] = uuid.uuid4()
            c.execute(m.AccountInvitation.__table__.insert().values(
                id=ids[name], username=name, role="user", token_prefix=name, token_hash=uuid.uuid4().hex * 2,
                created_at=long_ago, expires_at=long_ago, accepted_at=accepted, accepted_user_id=account,
                made_by_host=by_host))

    def ended():
        with two.engine.connect() as c:
            table = m.AccountInvitation
            found = {i for (i,) in c.execute(table.__table__.select().with_only_columns(table.id).where(
                *working_records.ended_invitation_conditions(table, now)))}
        return {name for name, i in ids.items() if i in found}
    assert ended() == {"unused", "orphan", "admin", "older"}
    with two.engine.begin() as c:
        c.execute(text("DELETE FROM users WHERE id = :i"), {"i": two.cy})
    assert ended() == set(ids)


def test_the_accounts_turn_at_its_vaults_is_taken_before_the_accounts_lock():
    """The order of the locks (app/services/sign_in.py): an account's turns before its row, in the actions that take
    both. Read from the code: the wait of one for the other cannot be made to happen alike on every machine."""
    import inspect
    source = inspect.getsource(host_accounts.set_entitlements)
    assert source.index("take_vault_turn(db, user.id)") < source.index("_write_own(db, user, wanted")
    source = inspect.getsource(host_accounts.delete_person)
    assert source.index("api._sessions_turn(") < source.rindex("refuse_a_manager(db, user)")
    assert account_limits.take_vault_turn
