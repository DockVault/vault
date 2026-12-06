"""How many web transfers the whole deployment has, for the Activity page's "Now" panel.

Each web process counts only its own (its operations registry and its admission gate). So every web process writes
its counts to Redis under a key of its own that lives TTL_SECONDS, again every PUBLISH_SECONDS (``run_forever``), and
the panel adds up its own counts and every other process's live key (``deployment``). A process that stops leaves
its key to run out. When Redis cannot be read the panel shows this process's counts alone, marked ``partial``. SFTP
transfers are not counted, as before.

Where the administration is served on demand, its own process (app/api/admin_server.py) answers the panel and counts
only the others (``count_own``): it serves the administration's networks alone, so its ceiling is not the one people
wait for, and the transfers made through it (an administrator's own) are not counted; it writes no key. A web process
always runs beside it and writes its key, so finding none counted means their counts are not known, never that they
are 0: ``partial``.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from typing import Callable

PREFIX = "activity:transfers:"
TTL_SECONDS = 20
PUBLISH_SECONDS = 5
FIELDS = ("in_progress", "in_flight", "waiting", "limit")
PROCESS = uuid.uuid4().hex      # this process's key


def _client(redis):
    if redis is not None:
        return redis
    from app.core.database import redis_client
    return redis_client


def publish(counts: dict, *, redis=None) -> bool:
    """Write this process's ``counts``; False when Redis did not take them."""
    try:
        _client(redis).setex(PREFIX + PROCESS, TTL_SECONDS, json.dumps({f: counts.get(f) for f in FIELDS}))
        return True
    except Exception:  # noqa: BLE001 -- the panel says partial when it cannot read the others either
        return False


def deployment(own: dict, *, redis=None, count_own: bool = True) -> dict:
    """``own`` (this process's counts, read now) plus every other process's live counts, with how many processes
    were counted; ``partial`` when the others could not be read.

    With ``count_own`` false (the administration on demand's own process) only the others are counted, and when none
    is (none could be read, or none had a live key) nothing is known: no process counted, no limit, ``partial``."""
    total = {f: (own.get(f) or 0) if count_own else 0 for f in FIELDS}
    counted = 1 if count_own else 0
    try:
        client = _client(redis)
        for key in client.scan_iter(match=PREFIX + "*", count=100):
            name = key.decode() if isinstance(key, bytes) else str(key)
            if name == PREFIX + PROCESS:
                continue
            raw = client.get(key)
            if raw is None:
                continue          # ran out between the scan and the read
            other = json.loads(raw)
            for f in FIELDS:
                total[f] += int(other.get(f) or 0)
            counted += 1
    except Exception:  # noqa: BLE001
        if not count_own:
            return _none_counted()
        return {**{f: own.get(f) for f in FIELDS}, "processes": 1, "partial": True}
    if not counted:
        return _none_counted()
    return {**total, "processes": counted}


def _none_counted() -> dict:
    """No process counted: the transfers are not known, never 0 (``deployment``)."""
    return {**{f: 0 for f in FIELDS}, "limit": None, "processes": 0, "partial": True}


async def run_forever(counts: Callable[[], dict], interval_seconds: float = PUBLISH_SECONDS) -> None:
    """Write this process's counts now and every ``interval_seconds``, off the event loop. Ends only when
    cancelled."""
    while True:
        try:
            await asyncio.to_thread(publish, counts())
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 -- the next write tries again
            pass
        await asyncio.sleep(interval_seconds)
