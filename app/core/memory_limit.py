"""The memory this container may use, read from its cgroup, else the host's (standard library only: the launcher,
run_combined.py, reads it too).

cgroup v2 says it in ``memory.max`` ("max": no limit), cgroup v1 in ``memory.limit_in_bytes`` (a number near the
largest it can hold: no limit). Inside a container both name the container's own cgroup.
"""
import os
from typing import Optional

CGROUP_V2 = "/sys/fs/cgroup/memory.max"
CGROUP_V1 = "/sys/fs/cgroup/memory/memory.limit_in_bytes"
_NO_LIMIT_FROM = 1 << 60


def _limit_in(path: str) -> Optional[int]:
    try:
        with open(path, "r", encoding="ascii") as f:
            raw = f.read().strip()
    except (OSError, ValueError):
        return None
    if not raw.isdigit():
        return None
    value = int(raw)
    return value if 0 < value < _NO_LIMIT_FROM else None


def _host_bytes() -> Optional[int]:
    try:
        value = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, ValueError, OSError):
        return None
    return value if value > 0 else None


def container_limit(v2: str = CGROUP_V2, v1: str = CGROUP_V1) -> Optional[int]:
    """The container's own limit in bytes, None when it has none (or none could be read)."""
    known = [value for value in (_limit_in(v2), _limit_in(v1)) if value]
    return min(known) if known else None


def memory_limit(v2: str = CGROUP_V2, v1: str = CGROUP_V1, host=_host_bytes) -> Optional[int]:
    """The memory this container may use, in bytes: the least of its cgroup limit and the host's memory. None
    when none could be read."""
    known = [value for value in (container_limit(v2, v1), host()) if value]
    return min(known) if known else None


def describe(limit: Optional[int]) -> str:
    """A limit as a person reads it: "336 MiB", "4 GiB"."""
    if limit is None:
        return "an amount that could not be read"
    mib = limit / (1024 * 1024)
    return f"{mib:.0f} MiB" if mib < 10240 else f"{mib / 1024:.0f} GiB"


def as_said() -> str:
    """What this container may use, said in a log line: its limit, or the host's memory when it has none."""
    own = container_limit()
    if own is not None:
        return f"this container may use {describe(own)}"
    host = _host_bytes()
    return (f"this container has no memory limit of its own; the host has {describe(host)}" if host
            else "this container's memory limit could not be read")
