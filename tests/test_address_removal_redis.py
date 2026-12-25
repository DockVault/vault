"""The cache's copy on the disk after the addresses left its keys (app/core/address_removal.py ``_cache_cleared``), on
the Redis that the setup files pin, in a throwaway container (docker).

The offline tests ask a stand-in, which knows what this file proves of the real server: that it says "ok" of a save that
was stopped or never begun, by what its account shows that a new one ended, and how it says that it refuses.
"""
import re
import secrets
import shutil
import socket
import subprocess
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import redis

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import address_removal as gone  # noqa: E402
from app.core import database, retention  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

COMPOSE = Path(__file__).resolve().parent.parent / "deploy" / "docker-compose.secure.yml"
IMAGE = re.search(r"^\s*image: (redis:\S+)$", COMPOSE.read_text(encoding="utf-8"), re.M).group(1)
_NAME = "dvhx-redis-noaddresses-" + secrets.token_hex(4)
SWITCHED = "2026-12-25T09:00:00Z"


def _docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, timeout=60)


@pytest.fixture
def server(request):
    """A Redis as the setup files start it (its folder in memory), with the arguments a test adds."""
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    reclaim_stale(_NAME)
    try:
        up = _docker("run", "-d", "--name", _NAME, "--read-only", "--tmpfs", "/data", "-p", f"127.0.0.1:{port}:6379",
                     IMAGE, "redis-server", *getattr(request, "param", ()))
        if up.returncode != 0:
            pytest.skip("could not start a throwaway cache: %s" % up.stderr[:200])
        client = redis.Redis(port=port, socket_timeout=2.0)
        for _ in range(60):
            try:
                client.ping()
                break
            except redis.RedisError:
                time.sleep(0.25)
        else:
            pytest.skip("the throwaway cache never answered")
        client.set("rate_limit:login_ip:203.0.113.9", 3)
        client.hset("publiclink:wrong:1", mapping={"203.0.113.10": 1, "place-" + "a" * 32: 2})
        client.set("rate_limit:login_user:ada", 1)
        yield client
    finally:
        _docker("rm", "-f", "-v", _NAME)


@pytest.fixture
def cleared(monkeypatch):
    """Run the step against a client as the pass at ``minute`` does; ``.record`` is what it writes down, ``.said`` the
    log's lines."""
    record, said = {"since": SWITCHED}, []

    @contextmanager
    def transaction():
        yield None

    monkeypatch.setattr(gone, "recorded", lambda db: dict(record))
    monkeypatch.setattr(gone, "_note", lambda db, **more: record.update(more))
    monkeypatch.setattr(retention, "_say", said.append)

    def run(client, minute=1):
        monkeypatch.setattr(database, "redis_client", client)
        return gone._cache_cleared(SimpleNamespace(transaction=transaction, now=datetime(2026, 12, 25, 9, minute)))
    run.record, run.said = record, said
    return run


def _named_on_disk():
    """The files of the server's folder that name an address."""
    return _docker("exec", _NAME, "grep", "-rl", "203.0.113", "/data").stdout.split()


@pytest.mark.parametrize("server", [(), ("--appendonly", "yes")], indirect=True, ids=["as shipped", "append-only too"])
def test_no_copy_names_one_once_it_is_over(server, cleared):
    server.save()
    server.config_set("slowlog-log-slower-than", 0)
    server.get("rate_limit:login_ip:203.0.113.9")
    server.config_set("slowlog-log-slower-than", 10000)
    assert _named_on_disk()
    assert cleared(server) is None and _named_on_disk() == [] and cleared.said == []
    assert not any(b"203.0.113" in entry["command"] for entry in server.slowlog_get(1000))
    assert server.exists("rate_limit:login_user:ada") and server.hlen("publiclink:wrong:1") == 1


def test_a_save_already_under_way_is_not_the_one(server, cleared):
    server.config_set("rdb-key-save-delay", 1_000_000)         # a second for each key
    server.bgsave()
    server.config_set("rdb-key-save-delay", 0)
    assert cleared(server) is None and _named_on_disk() == []


def test_a_save_that_was_stopped_is_begun_again(server, cleared, monkeypatch):
    """Redis says nothing of it: its last save is "ok" still, the one with the addresses in it."""
    server.save()
    server.config_set("rdb-key-save-delay", 1_000_000)
    monkeypatch.setattr(gone, "_COPY_SECONDS", 0)
    assert cleared(server) == gone.CACHE_WRITES
    _docker("exec", "-u", "0", _NAME, "sh", "-c", "kill -USR1 $(pgrep -f rdb-bgsave)")
    while server.info()["rdb_bgsave_in_progress"]:
        time.sleep(0.1)
    assert server.info()["rdb_last_bgsave_status"] == "ok" and _named_on_disk()
    server.config_set("rdb-key-save-delay", 0)
    monkeypatch.setattr(gone, "_COPY_SECONDS", 10)
    assert cleared(server) is None and _named_on_disk() == []


@pytest.mark.parametrize("server", [(), ("--save", "", "--appendonly", "yes")], indirect=True,
                         ids=["the copy", "the append-only file"])
def test_a_folder_that_cannot_be_written_to(server, cleared):
    server.bgsave() if server.config_get("save")["save"] else server.bgrewriteaof()
    while any(server.info()[k] for k in ("rdb_bgsave_in_progress", "aof_rewrite_in_progress")):
        time.sleep(0.1)
    where = _docker("exec", _NAME, "sh", "-c", "ls -d /data/appendonlydir || echo /data").stdout.decode().split()[-1]
    _docker("exec", "-u", "0", _NAME, "sh", "-c", f"chown 0:0 {where} && chmod 555 {where}")
    assert cleared(server) == gone.CACHE_FAILED and _named_on_disk()
    assert len(cleared.said) == 1 and gone.CACHE_FAILED in cleared.said[0]
    _docker("exec", "-u", "0", _NAME, "sh", "-c", f"chmod 777 {where}")
    assert cleared(server) is None and _named_on_disk() == []


def test_an_account_that_may_not_ask(server, cleared):
    server.save()
    server.acl_setuser("vault", enabled=True, passwords=["+p"], keys=["*"], channels=["*"],
                       categories=["+@all", "-@admin", "-@dangerous"])
    account = redis.Redis(port=server.connection_pool.connection_kwargs["port"], username="vault", password="p",
                          socket_timeout=2.0)
    for _ in range(2):
        assert cleared(account) is None and cleared.record["cache"]["unseen"] is True
    assert cleared.said == [f"Warning: KEEP_NO_ADDRESSES: {gone.CACHE_UNSEEN}"]
    assert not server.exists("rate_limit:login_ip:203.0.113.9") and _named_on_disk()
