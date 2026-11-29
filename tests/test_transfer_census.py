"""The Activity page's "Now" panel counts the web transfers of every web process, through Redis.

Each process writes its own counts under a key of its own that runs out, and the panel adds its own to every other
live key. Redis is a stand-in here.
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
