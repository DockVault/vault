"""The Activity page's "Now" panel counts the web transfers of every web process, through Redis.

Each process writes its own counts under a key of its own that runs out, and the panel adds its own to every other
live key. Where the administration is served on demand, its own process answers the panel and counts only the others:
it serves the administration's networks alone. Redis is a stand-in here.
"""
import json

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import transfer_census  # noqa: E402

pytestmark = pytest.mark.unit


class FakeRedis:
    def __init__(self):
        self.store, self.ttl = {}, {}

    def setex(self, key, ttl, value):
        self.store[key], self.ttl[key] = value, ttl

    def scan_iter(self, match, count=None):
        prefix = match.rstrip("*")
        return [k.encode() for k in list(self.store) if k.startswith(prefix)]

    def get(self, key):
        key = key.decode() if isinstance(key, bytes) else key
        return self.store.get(key)


class BrokenRedis:
    def __getattr__(self, name):
        def fail(*a, **k):
            raise ConnectionError("down")
        return fail


OWN = {"in_progress": 1, "in_flight": 2, "waiting": 0, "limit": 4}


def test_each_process_writes_its_counts_under_a_key_of_its_own_that_runs_out():
    redis = FakeRedis()
    assert transfer_census.publish(OWN, redis=redis)
    key = transfer_census.PREFIX + transfer_census.PROCESS
    assert json.loads(redis.store[key]) == OWN and redis.ttl[key] == transfer_census.TTL_SECONDS
    assert transfer_census.publish(OWN, redis=BrokenRedis()) is False


def test_the_panel_adds_every_other_process_to_its_own_counted_now():
    redis = FakeRedis()
    transfer_census.publish({"in_progress": 9, "in_flight": 9, "waiting": 9, "limit": 9}, redis=redis)   # stale own
    redis.setex(transfer_census.PREFIX + "other", 20, json.dumps({"in_progress": 3, "in_flight": 1, "waiting": 2,
                                                                  "limit": 4}))
    redis.setex("something:else", 20, "{}")
    assert transfer_census.deployment(OWN, redis=redis) == {"in_progress": 4, "in_flight": 3, "waiting": 2, "limit": 8,
                                                            "processes": 2}


def test_without_redis_the_panel_shows_this_process_alone_and_says_so():
    assert transfer_census.deployment(OWN, redis=BrokenRedis()) == {**OWN, "processes": 1, "partial": True}


def test_a_key_that_ran_out_between_the_scan_and_the_read_is_left_out():
    redis = FakeRedis()
    redis.setex(transfer_census.PREFIX + "gone", 20, json.dumps(OWN))
    redis.get = lambda key: None
    assert transfer_census.deployment(OWN, redis=redis)["processes"] == 1


def test_the_activity_page_reads_the_whole_deployment(monkeypatch):
    from app.api import api_server
    from app.core import database
    redis = FakeRedis()
    redis.setex(transfer_census.PREFIX + "other", 20, json.dumps({"in_progress": 5, "in_flight": 0, "waiting": 0,
                                                                  "limit": 4}))
    monkeypatch.setattr(database, "redis_client", redis)
    own = api_server._process_transfers()
    shown = api_server._activity_transfers()
    assert shown["in_progress"] == own["in_progress"] + 5 and shown["processes"] == 2


def test_the_now_panel_says_when_its_transfers_are_this_processs_alone(monkeypatch):
    """Redis out of reach: the other processes' counts cannot be read, and the Now panel's answer (/activity/now; the
    summary's "now" is the same now_panel) says its transfers are this process's alone. With Redis, the whole
    deployment's, and how many processes were counted."""
    from types import SimpleNamespace
    from _kept_db import kept_database
    from app.api import api_server
    from app.core import database
    with kept_database() as (factory, _engine):
        monkeypatch.setattr(database, "redis_client", BrokenRedis())
        with factory() as db:
            answer = api_server.activity_now(current_user=SimpleNamespace(), db=db)
        assert (answer["transfers_partial"], answer["transfer_processes"]) == (True, 1)
        redis = FakeRedis()
        redis.setex(transfer_census.PREFIX + "other", 20, json.dumps({"in_progress": 5, "in_flight": 0, "waiting": 0,
                                                                      "limit": 4}))
        monkeypatch.setattr(database, "redis_client", redis)
        with factory() as db:
            answer = api_server.activity_now(current_user=SimpleNamespace(), db=db)
        assert (answer["transfers_partial"], answer["transfer_processes"]) == (False, 2)


def test_a_process_that_serves_none_of_the_peoples_transfers_counts_the_others_alone():
    """Its own counts and its own limit are never added: the web server's are the panel's. With none counted (no live
    key, a key that ran out between the scan and the read, or Redis out of reach) nothing is known, and the answer
    says so: a web process always runs beside it, so none counted is never 0 transfers."""
    redis = FakeRedis()
    redis.setex(transfer_census.PREFIX + "web", 20, json.dumps({"in_progress": 3, "in_flight": 1, "waiting": 2,
                                                                "limit": 16}))
    assert transfer_census.deployment(OWN, redis=redis, count_own=False) == {
        "in_progress": 3, "in_flight": 1, "waiting": 2, "limit": 16, "processes": 1}
    unknown = {"in_progress": 0, "in_flight": 0, "waiting": 0, "limit": None, "processes": 0, "partial": True}
    assert transfer_census.deployment(OWN, redis=FakeRedis(), count_own=False) == unknown
    ran_out = FakeRedis()
    ran_out.setex(transfer_census.PREFIX + "web", 20, json.dumps(OWN))
    ran_out.get = lambda key: None
    assert transfer_census.deployment(OWN, redis=ran_out, count_own=False) == unknown
    assert transfer_census.deployment(OWN, redis=BrokenRedis(), count_own=False) == unknown
    # A process that counts its own always counts at least one, so this answer is the administration on demand's alone.
    assert transfer_census.deployment(OWN, redis=FakeRedis()) == {**OWN, "processes": 1}


@pytest.mark.parametrize("mode, declared, own_counted", [
    ("on_demand", "ADMIN", False),
    ("on_demand", "USER", True),
    ("on_demand", None, True),
    ("combined", "ADMIN", True),
    ("combined", None, True),
])
def test_the_administration_on_demands_own_process_leaves_itself_out(monkeypatch, mode, declared, own_counted):
    """The administration on demand's own process serves the administration's networks alone: the people's transfers
    and the ceiling they wait for are the web server's, so an administrator never reads twice the people's ceiling
    while people wait. Every other process (and every process of a combined deployment) counts its own as well."""
    from app.api import api_server
    from app.core import database, surfaces
    from app.core.config import settings
    monkeypatch.setattr(settings, "admin_surface", mode)
    monkeypatch.setattr(surfaces, "_declared", getattr(surfaces, declared) if declared else None)
    monkeypatch.setattr(api_server, "_process_transfers",
                        lambda: {"in_progress": 1, "in_flight": 1, "waiting": 0, "limit": 16})
    redis = FakeRedis()
    redis.setex(transfer_census.PREFIX + "web", 20, json.dumps({"in_progress": 2, "in_flight": 2, "waiting": 1,
                                                                "limit": 16}))
    monkeypatch.setattr(database, "redis_client", redis)
    shown = api_server._activity_transfers()
    if own_counted:
        assert (shown["in_flight"], shown["limit"], shown["processes"]) == (3, 32, 2)
    else:
        assert (shown["in_flight"], shown["limit"], shown["processes"]) == (2, 16, 1)


def test_the_administration_on_demands_now_panel_says_when_no_web_process_could_be_counted(monkeypatch):
    """The answer the Now panel draws (/activity/now; the summary's "now" is the same now_panel), from the
    administration on demand's own process: with the web server's count live, it and its ceiling alone; with none
    live, or Redis out of reach, no count known (partial, no process, no ceiling), never a 0 that reads as idle."""
    from types import SimpleNamespace
    from _kept_db import kept_database
    from app.api import api_server
    from app.core import database, surfaces
    from app.core.config import settings
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    monkeypatch.setattr(surfaces, "_declared", surfaces.ADMIN)
    shape = ("transfers_partial", "transfer_processes", "transfer_limit", "transfers_in_flight")
    with kept_database() as (factory, _engine):
        live = FakeRedis()
        live.setex(transfer_census.PREFIX + "web", 20, json.dumps({"in_progress": 2, "in_flight": 2, "waiting": 0,
                                                                   "limit": 16}))
        for redis, expected in ((live, (False, 1, 16, 2)), (FakeRedis(), (True, 0, None, 0)),
                                (BrokenRedis(), (True, 0, None, 0))):
            monkeypatch.setattr(database, "redis_client", redis)
            with factory() as db:
                answer = api_server.activity_now(current_user=SimpleNamespace(), db=db)
            assert tuple(answer[k] for k in shape) == expected, (type(redis).__name__, answer)
