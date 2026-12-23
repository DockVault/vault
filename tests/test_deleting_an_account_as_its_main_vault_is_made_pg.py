"""The deletion of an account at the moment of its first sign-in, whose page asks for the main vault (GET
/vaults/default makes it), on a real PostgreSQL in a throwaway container (docker; app/api/api_server.py delete_user,
app/core/host_accounts.py delete_person, app/core/default_vault.py ensure).

Both deletions take the person's turn at the vaults they own (app/core/account_limits.py take_vault_turn), the turn a
vault's create takes, before they read which vaults go with the account, and hold it to their commit. So:

  * the vault first: its rows written and not yet committed when the deletion starts. The deletion waits, then finds
    the vault and deletes it with the account;
  * the deletion first: its reading made, nothing deleted yet, when the page asks. The making waits until the deletion
    has committed, then finds no account and is answered 404 with a sentence.

Without the turn, a vault made after the deletion had read which vaults go was missed: the account's delete answered
500 (a vault without an owner is refused by ck_vault_owner_or_room), and the account stayed.

Each side runs in a thread with a connection of its own. tests/test_chat_core.py covers the answers offline.
"""
import secrets
import threading
import time
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_deleting_an_account_in_a_case_pg import _person, pg_url  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.api import default_vault_router, ecc_router  # noqa: E402
from app.core import account_limits, default_vault, endpoint_permissions, host_accounts  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit
_REQUEST = SimpleNamespace(headers={}, client=None, state=SimpleNamespace())


class _Side(threading.Thread):
    """One side of the race: ``step`` with a session of its own; ``outcome`` is its answer, or what it raised."""

    def __init__(self, url, step):
        super().__init__(daemon=True)
        self.url, self.step, self.outcome = url, step, None

    def run(self):
        engine = create_engine(self.url)
        db = sessionmaker(bind=engine, autoflush=False)()       # as the application's (app/core/database.py)
        try:
            self.outcome = ("ok", self.step(db))
        except api.HTTPException as refused:
            self.outcome = (refused.status_code, refused.detail)
        except Exception as failed:  # noqa: BLE001 -- what the test is about
            self.outcome = ("failed", f"{type(failed).__name__}: {str(failed)[:300]}")
        finally:
            db.close()
            engine.dispose()


class _Gate:
    """Holds the one that comes to it until it is opened."""

    def __init__(self):
        self.reached, self.open = threading.Event(), threading.Event()

    def __call__(self):
        if not self.reached.is_set():
            self.reached.set()
            assert self.open.wait(60), "the gate was never opened"


def _waits_for_the_vault_turn(url, side, timeout=20) -> bool:
    """True once somebody waits for a turn at a person's vaults; False when ``side`` ended first, or none came."""
    engine = create_engine(url)
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and side.is_alive():
            with engine.connect() as c:
                if c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = :c "
                                  "AND NOT granted"), {"c": account_limits.VAULTS_LOCK}).scalar():
                    return True
            time.sleep(0.05)
        return False
    finally:
        engine.dispose()


@pytest.fixture
def two(pg_url, tmp_path, monkeypatch):  # noqa: F811
    """root, an administrator, and cy, whose first sign-in it is."""
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path / "storage"))
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.9")
    monkeypatch.setattr(endpoint_permissions, "endpoint_permission_denial", lambda *a, **k: None)
    tag = secrets.token_hex(3)
    engine = create_engine(pg_url)
    with engine.begin() as c:
        root, cy = _person(c, "root-" + tag, "ADMIN"), _person(c, "cy-" + tag)
    yield SimpleNamespace(url=pg_url, engine=engine, root=root, cy=cy)
    engine.dispose()


def _deletion(two, who):
    delete_user = api.delete_user
    while hasattr(delete_user, "__wrapped__"):
        delete_user = delete_user.__wrapped__

    def by_an_administrator(db):
        return run_coroutine(delete_user(user_id=two.cy, current_user=db.get(m.User, two.root), db=db, request=None))

    def by_the_host(db):
        return host_accounts.delete_person(db, api, db.get(m.User, two.cy))
    return _Side(two.url, by_an_administrator if who == "administrator" else by_the_host)


def _first_sign_in(two):
    return _Side(two.url, lambda db: default_vault_router.get_default_vault(
        request=_REQUEST, current_user=db.get(m.User, two.cy), db=db))


def _left(two) -> dict:
    with two.engine.connect() as c:
        return {what: c.execute(text(f"SELECT count(*) FROM {table} WHERE {column} = :i"), {"i": two.cy}).scalar()
                for what, table, column in (("accounts", "users", "id"), ("vaults", "vaults", "owner_id"),
                                            ("main vaults", "default_vaults", "user_id"),
                                            ("storage", "vault_storage_grants", "user_id"))}


NOTHING = {"accounts": 0, "vaults": 0, "main vaults": 0, "storage": 0}


@pytest.mark.docker
@pytest.mark.parametrize("who", ["administrator", "host"])
def test_a_main_vault_being_made_as_the_deletion_starts_is_deleted_with_the_account(two, monkeypatch, who):
    """Mutation: the turn taken out of the deletion: it does not wait, caught."""
    gate, grant = _Gate(), api._write_vault_grant
    monkeypatch.setattr(api, "_write_vault_grant", lambda *a, **k: (grant(*a, **k), gate())[0])
    made, deleting = _first_sign_in(two), _deletion(two, who)
    made.start()
    assert gate.reached.wait(60), made.outcome                 # the vault written, not committed
    deleting.start()
    waited = _waits_for_the_vault_turn(two.url, deleting)
    gate.open.set()
    deleting.join(60)
    made.join(60)
    assert waited, "the deletion read which vaults go while one was being made"
    assert deleting.outcome[0] == "ok", deleting.outcome
    # The page has its vault, or, when the deletion went first at the Shared folder, the plain answer.
    assert made.outcome[0] == "ok" or made.outcome == (404, default_vault.REASONS[default_vault.GONE]), made.outcome
    assert _left(two) == NOTHING


@pytest.mark.docker
@pytest.mark.parametrize("who", ["administrator", "host"])
def test_a_main_vault_asked_for_while_the_deletion_is_under_way_is_not_made(two, monkeypatch, who):
    """Mutation: the turn taken out of the deletion: the vault is made meanwhile and the account's delete fails, or
    leaves a vault no record names; the reading of the account under the turn taken out of ensure: caught by the
    answer."""
    gate, rotations = _Gate(), ecc_router.record_rotations_owed_by
    monkeypatch.setattr(ecc_router, "record_rotations_owed_by", lambda db, uid: (gate(), rotations(db, uid))[1])
    asked, deleting = _first_sign_in(two), _deletion(two, who)
    deleting.start()
    assert gate.reached.wait(60), deleting.outcome             # which vaults go: read; nothing deleted
    asked.start()
    waited = _waits_for_the_vault_turn(two.url, asked)
    gate.open.set()
    deleting.join(60)
    asked.join(60)
    assert deleting.outcome[0] == "ok", deleting.outcome
    assert waited, "the vault was made while the deletion was under way"
    assert asked.outcome == (404, default_vault.REASONS[default_vault.GONE]), asked.outcome
    assert _left(two) == NOTHING
