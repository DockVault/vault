"""The vault-password attempt counter: fail-closed, failure-only, Redis with a DB fallback.

The (vault, account) wrong-attempt counter runs synchronously on the loop at three sites (the vault
gate, the device-grant proof, the temp-credential mint proof). During a Redis outage it must NOT skip
-- skipping would leave vault-password guessing unthrottled -- so while the breaker is open it uses
the durable DB fallback WITHOUT touching the socket (no stall), and if the DB is unreachable too it
fails closed (reports over-limit). Only a wrong attempt burns (failure-only), and a Redis error opens
the guard's private memory, never the limiter's breaker.
"""
import time

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import vault_attempt_throttle as V
from app.core import rate_limiter as R
from app.core import redis_guard as G

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _reset():
    R._cb_record_success()
    G.guard_record_success()
    with R._cb_lock:
        R._cb_probe_thread = None
        R._cb_last_attempt_at = R._cb_monotonic()
    yield
    R._cb_record_success()
    G.guard_record_success()


class _FakeRedis:
    def __init__(self, count=None, fail=False):
        self.count = count
        self.fail = fail
        self.calls = []

    def get(self, key):
        self.calls.append("get")
        if self.fail:
            raise RuntimeError("redis down")
        return str(self.count) if self.count is not None else None

    def eval(self, script, keys, *args):
        self.calls.append(("eval", keys, *args))
        if self.fail:
            raise RuntimeError("redis down")
        return 1

    def hexists(self, key, field):
        self.calls.append(("hexists", key, field))
        if self.fail:
            raise RuntimeError("redis down")
        return field == "known"


def test_over_limit_reads_redis_when_healthy(monkeypatch):
    fake = _FakeRedis(count=3)
    monkeypatch.setattr(V, "redis_client", fake)
    assert V.over_limit("k", 5, 60) is False       # 3 < 5
    assert V.over_limit("k", 3, 60) is True         # 3 >= 3
    assert "get" in fake.calls


def test_burn_increments_redis_when_healthy(monkeypatch):
    fake = _FakeRedis()
    monkeypatch.setattr(V, "redis_client", fake)
    assert V.burn("k", 60, "m") == 1
    assert fake.calls == [("eval", 2, "k", "k:refused", "m", 60)]


def test_a_repeat_is_asked_of_redis_alone_and_an_outage_knows_of_none(monkeypatch):
    fake = _FakeRedis()
    monkeypatch.setattr(V, "redis_client", fake)
    assert V.refused_before("k", "known") is True and V.refused_before("k", "m") is False
    assert fake.calls == [("hexists", "k:refused", "known"), ("hexists", "k:refused", "m")]
    down = _FakeRedis(fail=True)
    monkeypatch.setattr(V, "redis_client", down)
    assert V.refused_before("k", "known") is False
    assert G.guard_private_open(time.time()) is True
    down.calls.clear()
    assert V.refused_before("k", "known") is False
    assert down.calls == [], "asked again over a socket known to stall"


def test_over_limit_uses_the_db_without_touching_the_socket_while_the_breaker_is_open(monkeypatch):
    # The reviewer's pin: breaker open + at the limit -> refuse, with NO Redis stall.
    fake = _FakeRedis(count=999)               # would say over-limit if consulted
    monkeypatch.setattr(V, "redis_client", fake)
    monkeypatch.setattr(V, "_db_count", lambda rate_key, window: 5)
    R._cb_record_failure(time.time())          # breaker open -> guard open
    assert V.over_limit("k", 5, 60) is True    # decided by the DB (5 >= 5)
    assert fake.calls == []                    # never touched the socket -> no stall


def test_burn_uses_the_db_without_touching_the_socket_while_the_breaker_is_open(monkeypatch):
    fake = _FakeRedis()
    monkeypatch.setattr(V, "redis_client", fake)
    burned = {"n": 0}
    monkeypatch.setattr(V, "_db_burn", lambda rate_key, window: burned.__setitem__("n", burned["n"] + 1))
    R._cb_record_failure(time.time())
    assert V.burn("k", 60, "m") == 1
    assert V.burn("k", 60, "m") == 1
    assert fake.calls == [] and burned["n"] == 2, "the fallback keeps no marks: every wrong attempt counts"


def test_a_refusal_that_is_no_wrong_attempt_is_counted_in_redis_then_in_the_db_then_as_the_first(monkeypatch):
    """For the audit log's rows. Mutations: the database's count left out during an outage (each try would be the first
    again); a lost count that raises, which would turn the refusal into a server error: caught."""
    fake = _FakeRedis()
    monkeypatch.setattr(V, "redis_client", fake)
    assert V.refused_times("k:7:expired", 60) == 1
    assert fake.calls == [("eval", 1, "k:7:expired", 60)]
    fake.calls.clear()
    held = {}
    monkeypatch.setattr(V, "_db_burn", lambda key, window: held.__setitem__(key, held.get(key, 0) + 1))
    monkeypatch.setattr(V, "_db_count", lambda key, window: held.get(key, 0))
    R._cb_record_failure(time.time())
    assert [V.refused_times("k:7:expired", 60) for _ in range(3)] == [1, 2, 3] and fake.calls == []

    def _down(*a):
        raise RuntimeError("db down")
    monkeypatch.setattr(V, "_db_burn", _down)
    assert V.refused_times("k:7:expired", 60) == 1


def test_over_limit_fails_closed_when_redis_and_the_db_are_both_unavailable(monkeypatch):
    fake = _FakeRedis(fail=True)
    monkeypatch.setattr(V, "redis_client", fake)

    def _db_down(rate_key, window):
        raise RuntimeError("db down")

    monkeypatch.setattr(V, "_db_count", _db_down)
    assert V.over_limit("k", 5, 60) is True    # both down -> refuse rather than unthrottle


def test_a_redis_error_opens_the_private_memory_not_the_breaker(monkeypatch):
    fake = _FakeRedis(fail=True)
    monkeypatch.setattr(V, "redis_client", fake)
    monkeypatch.setattr(V, "_db_count", lambda rate_key, window: 0)
    V.over_limit("k", 5, 60)
    assert G.guard_private_open(time.time()) is True   # its own memory opened
    assert R._cb_is_open(time.time()) is False          # the shared breaker stayed closed
