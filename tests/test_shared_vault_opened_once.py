"""A shared vault left open on the screen writes "Shared vault opened" once, not every 20 seconds.

The web app asks GET /vaults/{id} again every 20 seconds while the vault is on the screen, with the header
X-Access-Check, to notice that the access was taken away. For someone who reaches the vault through a share each of
those questions left a row, 180 an hour. The route itself runs here, against stand-ins for the database's answers. The
same thing in a browser, against a running vault: test_ui_page_follows_its_notice.py.
"""
import inspect
import re
import uuid
from datetime import datetime
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import redis_guard, share_openings  # noqa: E402

pytestmark = pytest.mark.unit

READ_ONLY = {"read": True, "write": False, "delete": False, "manage": False}


class Cache:
    """The few commands the record uses, over a clock the test moves."""

    def __init__(self):
        self.now, self.kept, self.down = 0, {}, False

    def exists(self, key):
        if self.down:
            raise ConnectionError("the cache cannot be reached")
        return int(self.kept.get(key, -1) > self.now)

    def set(self, key, value, ex=None):
        if self.down:
            raise ConnectionError("the cache cannot be reached")
        self.kept[key] = self.now + ex


class World:
    def __init__(self, monkeypatch):
        self.rows, self.views, self.session, self.reach = [], [], "session-1", "share"
        self.address, self.places = "192.0.2.7", []
        self.cache, self.audit_fails, self.rollbacks = Cache(), False, 0
        self.user = SimpleNamespace(id=uuid.uuid4(), username="reader", role="user")
        now = datetime(2026, 12, 1)
        self.vault = SimpleNamespace(
            id=uuid.uuid4(), name="Plans", description=None, type="standard", owner_id=uuid.uuid4(), room_id=None,
            password_hash=None, expire_files_after_days=None, expire_files_unit="days", unlock_remember_minutes=None,
            size_limit=None, total_size_bytes=0, file_count=0, created_at=now, updated_at=now,
            is_active=True, enc_name=None, enc_description=None, name_key_version=None)
        world = self

        class Permissions:
            def __init__(self, db):
                pass

            def get_vault_permissions(self, user, vault_id, allow_share=False):
                if world.reach == "member":
                    return READ_ONLY
                return READ_ONLY if allow_share and world.reach == "share" else None

            def can_access_vault(self, user, vault_id, needed):
                return READ_ONLY[needed.value]

        class Vaults:
            def __init__(self, db, permissions):
                pass

            def get_vault(self, *args, **kwargs):
                return world.vault

        class Log:
            def __init__(self, db):
                pass

            def log_action(self, **row):
                if world.audit_fails:
                    raise RuntimeError("the row could not be written")
                world.rows.append((row["action"], row["user"].username, row["details"]["vault_id"]))
                world.places.append(row["ip_address"])

        query = SimpleNamespace(filter=lambda *a: SimpleNamespace(first=lambda: None))
        self.db = SimpleNamespace(query=lambda *a: query, rollback=self._rollback)
        monkeypatch.setattr(api, "PermissionService", Permissions)
        monkeypatch.setattr(api, "VaultService", Vaults)
        monkeypatch.setattr(api, "AuditLogger", Log)
        monkeypatch.setattr(api, "get_client_ip", lambda request: self.address)
        monkeypatch.setattr(api, "_force_no_remember_vault_password", lambda db: False)
        monkeypatch.setattr(api, "_is_vault_favorite", lambda *a: False)
        monkeypatch.setattr(api, "_vault_view_times", lambda *a: {})
        monkeypatch.setattr(api, "_stamp_vault_view", lambda db, user, vault_id: self.views.append(vault_id))
        monkeypatch.setattr(api, "_current_session_hash", lambda request: self.session)
        monkeypatch.setattr("app.core.owner_access.member_review_shown", lambda *a: None)
        monkeypatch.setattr("app.core.database.redis_client", self.cache)
        # The guard's own memory of an outage is process state: each test starts and ends without one.
        monkeypatch.setattr(redis_guard, "_guard_open_until", 0.0)
        monkeypatch.setattr(redis_guard, "guard_is_open", lambda now: False)

    def _rollback(self):
        self.rollbacks += 1

    def get(self, check=None):
        route = inspect.unwrap(api.get_vault)
        return run_coroutine(route(vault_id=self.vault.id, request=SimpleNamespace(headers={}), x_vault_password=None,
                                   x_access_check=check, current_user=self.user, db=self.db))

    def opened(self):
        assert all(row == ("share_opened", "reader", str(self.vault.id)) for row in self.rows), self.rows
        return len(self.rows)


@pytest.fixture
def world(monkeypatch):
    return World(monkeypatch)


def test_a_vault_left_open_for_almost_an_hour_leaves_one_row(world):
    assert world.get().via_share == {"view_only": False, "preview": True}
    for _ in range(179):
        world.cache.now += 20
        world.get(check="1")
    assert world.opened() == 1
    assert len(world.views) == 1


def test_every_opening_leaves_its_own_row(world):
    for _ in range(3):
        world.get()
        world.get(check="1")
    assert world.opened() == 3


def test_a_client_that_only_ever_says_it_checks_leaves_its_row_too(world):
    for _ in range(4):
        world.get(check="1")
    assert world.opened() == 1


def test_another_sign_in_and_another_vault_are_on_record_for_themselves(world):
    world.get()
    world.session = "session-2"
    world.get(check="1")
    assert world.opened() == 2
    first, world.vault.id = world.vault.id, uuid.uuid4()
    world.get(check="1")
    assert [row[2] for row in world.rows] == [str(first), str(first), str(world.vault.id)]


def test_a_session_renewed_while_the_vault_stays_open_is_the_same_sign_in(world):
    """Whoever works in the vault gets a new session once half of its time is over, without a word: nobody opened the
    shared vault again. Another sign-in from the same address did."""
    world.user._sign_in_id = "sign-in-1"
    world.get()
    for renewed in range(1, 4):
        world.cache.now += 15 * 60 - 60
        world.session = f"session-1 renewed {renewed}"
        world.get(check="1")
    assert world.opened() == 1
    world.user._sign_in_id = "sign-in-2"
    world.get(check="1")
    assert world.opened() == 2


def test_a_vault_left_open_for_long_leaves_a_row_an_hour(world):
    world.get()
    for _ in range(5 * 60):
        world.cache.now += 60
        world.get(check="1")
    assert world.opened() == 1 + 5


def test_a_sign_in_used_from_another_address_leaves_a_row_that_says_so(world):
    world.get()
    world.address = "198.51.100.9"
    world.get(check="1")
    world.get(check="1")
    world.address = "192.0.2.7"
    world.get(check="1")
    assert world.opened() == 2 and world.places == ["192.0.2.7", "198.51.100.9"]


def test_while_the_cache_cannot_be_asked_every_question_leaves_its_row(world):
    world.get()
    world.cache.down = True
    world.get(check="1")
    world.get(check="1")
    assert world.opened() == 3


def test_a_request_of_no_session_is_always_recorded(world):
    world.session = None
    world.get(check="1")
    world.get(check="1")
    assert world.opened() == 2
    assert world.cache.kept == {}


def test_a_row_that_could_not_be_written_is_not_on_record(world):
    world.audit_fails = True
    assert world.get().name == "Plans"            # the opening itself goes through
    assert world.rollbacks == 1 and world.cache.kept == {}
    world.audit_fails = False
    world.get(check="1")
    assert world.opened() == 1


def test_a_member_leaves_no_row_and_is_not_looked_up(world):
    world.reach = "member"
    world.get()
    world.get(check="1")
    assert world.rows == [] and world.cache.kept == {}


def test_the_record_names_neither_the_sign_in_nor_the_address(world):
    world.get()
    (key,) = world.cache.kept
    assert re.fullmatch(re.escape(share_openings.KEY) + "[0-9a-f]{64}:" + str(world.vault.id), key)
    assert "session-1" not in key and "192.0.2.7" not in key
