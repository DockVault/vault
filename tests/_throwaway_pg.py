"""The throwaway PostgreSQL containers of the tests that start their own: what an earlier run left is reclaimed.

A test module names its container <base>-<8 hex digits>, a name of its own each run, so two lanes on one host never
remove each other's database. A run that ends before its fixture's ``finally`` (a timeout that ends the process, a
lane stopped by hand) leaves its container running. The next run of a module with that base removes every container
named <base>-<8 hex digits> created more than STALE ago: no live run's container is that old (a module's container
lives for the minutes its tests take), and nothing but these tests makes a container of such a name.
"""
import re
import subprocess
from datetime import datetime, timedelta, timezone

STALE = timedelta(hours=2)


def _docker(*args, timeout=60):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _created(name):
    """When the container ``name`` was created (UTC), or None when Docker does not say."""
    try:
        out = _docker("inspect", "-f", "{{.Created}}", name).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None
    found = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", out)
    if not found:
        return None
    return datetime.strptime(found.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def reclaim_stale(name, now=None):
    """Remove the containers an earlier run of this kind left behind (see the module's text); returns their names.
    ``name`` is this run's own container name, <base>-<8 hex digits>, which is never removed here."""
    base = name.rsplit("-", 1)[0]
    ours = re.compile(re.escape(base) + r"-[0-9a-f]{8}")
    try:
        listed = _docker("ps", "-a", "--filter", f"name={base}-", "--format", "{{.Names}}", timeout=30).stdout.split()
    except (OSError, subprocess.TimeoutExpired):
        return []
    now = now or datetime.now(timezone.utc)
    removed = []
    for other in listed:
        if other == name or not ours.fullmatch(other):
            continue
        created = _created(other)
        if created is not None and now - created > STALE:
            try:
                _docker("rm", "-f", other)
            except (OSError, subprocess.TimeoutExpired):
                continue
            removed.append(other)
    return removed
