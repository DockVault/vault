"""The memory the vault may use, read from its container's cgroup and the host's /proc/meminfo (standard library only:
the launcher, run_combined.py, reads it too).

cgroup v2 says the container's limit in ``memory.max`` ("max": no limit), cgroup v1 in ``memory.limit_in_bytes`` (a
number near the largest it can hold: no limit). Inside a container both name the container's own cgroup.

Where the container has a limit of its own, at most the host's memory, that limit is what the vault may use. Where it
has none, or one above the host's memory, the host's memory is shared with what else runs there (the database, the
cache, the system), so what the vault may use is what the host had free when the vault started (``MemAvailable``)
plus what the vault itself used then (its cgroup's memory less the file cache, which ``MemAvailable`` counts already;
outside a container, this process's resident memory). It is read once, at the start: see app/core/hash_slots.py.

What is free changes all the time, and is read when it is asked for (``free_now``). A file in a tmpfs is memory in use,
though the system counts it among the file cache: it cannot be dropped as the cache of a file on a disk can. Nor can
a part of a file that has yet to be written to its disk, or is just being written: the system can drop it a moment
later, and at a container's limit it does not wait for that. Who is about to take much at once asks for what is free
without those (``at_once``).

Every reading takes ``root``, the directory the system's files are read under ("/"), so a test can lay out files of
its own.
"""
import os
from typing import NamedTuple, Optional

CGROUP_V2 = "sys/fs/cgroup/memory.max"
CGROUP_V2_CURRENT = "sys/fs/cgroup/memory.current"
CGROUP_V2_STAT = "sys/fs/cgroup/memory.stat"
CGROUP_V1 = "sys/fs/cgroup/memory/memory.limit_in_bytes"
CGROUP_V1_USAGE = "sys/fs/cgroup/memory/memory.usage_in_bytes"
CGROUP_V1_STAT = "sys/fs/cgroup/memory/memory.stat"
MEMINFO = "proc/meminfo"
STATM = "proc/self/statm"
MOUNTS = "proc/self/mounts"
OWN_STATUS = "proc/self/status"
_NO_LIMIT_FROM = 1 << 60


def _read(root: str, path: str) -> Optional[str]:
    try:
        with open(os.path.join(root, path), "r", encoding="ascii") as f:
            return f.read()
    except (OSError, ValueError):
        return None


def _number_in(root: str, path: str) -> Optional[int]:
    raw = (_read(root, path) or "").strip()
    if not raw.isdigit():
        return None
    value = int(raw)
    return value if 0 < value < _NO_LIMIT_FROM else None


def _fields(text: Optional[str]) -> dict:
    """``name value`` lines (memory.stat) or ``Name: value kB`` lines (meminfo), in bytes, by name."""
    found = {}
    for line in (text or "").splitlines():
        parts = line.replace(":", " ").split()
        if len(parts) >= 2 and parts[1].isdigit():
            found[parts[0]] = int(parts[1]) * (1024 if parts[2:3] == ["kB"] else 1)
    return found


def _host_bytes() -> Optional[int]:
    """The host's memory, as the system says it."""
    try:
        value = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, ValueError, OSError):
        return None
    return value if value > 0 else None


def container_limit(root: str = "/") -> Optional[int]:
    """The container's own limit in bytes, None when it has none (or none could be read)."""
    known = [value for value in (_number_in(root, CGROUP_V2), _number_in(root, CGROUP_V1)) if value]
    return min(known) if known else None


def host_total(root: str = "/") -> Optional[int]:
    """The host's memory: ``MemTotal``, else (on this system) what the system says."""
    total = _fields(_read(root, MEMINFO)).get("MemTotal")
    if total:
        return total
    return _host_bytes() if root == "/" else None


def host_available(root: str = "/") -> Optional[int]:
    """What the host can give now without swapping: ``MemAvailable``."""
    return _fields(_read(root, MEMINFO)).get("MemAvailable") or None


def vault_in_use(root: str = "/", *, at_once: bool = False) -> Optional[int]:
    """What the vault uses now: its cgroup's memory less what the system drops when somebody needs it, else this
    process's resident memory. That is the file cache (files in a tmpfs are none) and, where the system says it (v2),
    its own caches of file names. ``at_once``: parts of files that are yet to be written, or just being written, are in
    use too, where the system says how much they are."""
    for usage_path, stat_path, names in ((CGROUP_V2_CURRENT, CGROUP_V2_STAT,
                                          (("file", "shmem", "file_dirty", "file_writeback"),)),
                                         (CGROUP_V1_USAGE, CGROUP_V1_STAT,
                                          (("total_cache", "total_shmem", "total_dirty", "total_writeback"),
                                           ("cache", "shmem", "dirty", "writeback")))):
        usage = _number_in(root, usage_path)
        if usage:
            stat = _fields(_read(root, stat_path))
            files, tmpfs, *unwritten = next((of for of in names if of[0] in stat), names[0])
            stays = stat.get(tmpfs, 0) + (sum(stat.get(name, 0) for name in unwritten) if at_once else 0)
            cache = max(0, stat.get(files, 0) - stays) + stat.get("slab_reclaimable", 0)
            if usage > cache:
                return usage - cache
            # The two files are read one after the other, and the cache may have grown between: what the process says.
    pages = (_read(root, STATM) or "").split()
    if len(pages) >= 2 and pages[1].isdigit():
        try:
            return int(pages[1]) * os.sysconf("SC_PAGE_SIZE") or None
        except (AttributeError, ValueError, OSError):
            return None
    return None


def free_now(root: str = "/") -> Optional[int]:
    """What the vault can still take now: what its container's limit leaves it, and never more than the host has free.
    None when neither can be read."""
    left = []
    own, used = container_limit(root), vault_in_use(root)
    if own is not None and used is not None:
        left.append(own - used)
    host = host_available(root)
    if host is not None:
        left.append(host)
    return max(0, min(left)) if left else None


def left_at_once(root: str = "/") -> Optional[int]:
    """What its container's own limit leaves the vault for something that takes its memory at once, without waiting for
    parts of files to be written (vault_in_use). None when that cannot be read. What the host has free is not asked: a
    host that is short makes room (its caches, its swap), a container at its limit is ended."""
    own, used = container_limit(root), vault_in_use(root, at_once=True)
    return None if own is None or used is None else max(0, own - used)


def own_use(root: str = "/") -> int:
    """What this process uses of its own (no shared libraries), 0 when it cannot be read."""
    return _fields(_read(root, OWN_STATUS)).get("RssAnon", 0)


def is_memory(path: str, root: str = "/") -> bool:
    """Whether files under ``path`` are kept in memory (a tmpfs), as the system's list of mounts says."""
    found = ("", "")
    for line in (_read(root, MOUNTS) or "").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        at = parts[1].rstrip("/")
        if (path == at or path.startswith(at + "/")) and len(at) >= len(found[0]):
            found = (at, parts[2])
    return found[1] in ("tmpfs", "ramfs")


class Reading(NamedTuple):
    limit: Optional[int]     # the bytes the vault may use; None when nothing could be read
    how: str                 # how it was found, said in a log line
    own: bool = False        # whether it is the container's own limit


def for_the_vault(root: str = "/") -> Reading:
    """What the vault may use, and how that was found; see the module."""
    own = container_limit(root)
    host = host_total(root)
    if own is not None and (host is None or own <= host):
        return Reading(own, "its container's limit", True)
    free = host_available(root)
    used = vault_in_use(root)
    if free is not None and used is not None:
        if own is not None and own < free + used:
            return Reading(own, "its container's limit", True)
        return Reading(free + used, f"what the host had free as the vault started, {describe(free)}, and what the "
                                    f"vault used then, {describe(used)}")
    if host is not None:
        return Reading(host, "the host's memory")
    return Reading(None, "nothing that could be read")


def describe(limit: Optional[int]) -> str:
    """A limit as a person reads it: "336 MiB", "4096 MiB", and in GiB from 10 GiB: "16 GiB"."""
    if limit is None:
        return "an amount that could not be read"
    mib = limit / (1024 * 1024)
    return f"{mib:.0f} MiB" if mib < 10240 else f"{mib / 1024:.0f} GiB"


def as_said(root: str = "/") -> str:
    """What this container may use, said in a log line: its limit, with the host's memory where the host has less
    (the limit is then not what runs out), or the host's memory when it has none."""
    own = container_limit(root)
    host = host_total(root)
    if own is not None:
        said = f"this container may use {describe(own)}"
        return said + (f"; the host has {describe(host)}" if host is not None and host < own else "")
    return (f"this container has no memory limit of its own; the host has {describe(host)}" if host
            else "this container's memory limit could not be read")
