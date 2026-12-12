"""What an earlier run of the tests left of its throwaway PostgreSQL container is removed, and nothing else.

Docker is stubbed: these check which containers the helper removes, never a real one."""
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

import _throwaway_pg as tp

pytestmark = pytest.mark.unit

NOW = datetime(2026, 11, 27, 18, 0, tzinfo=timezone.utc)
MINE = "dvhx-pg-audit-0a1b2c3d"
CREATED = {
    MINE: "2026-11-27T17:59:00.000000001Z",                     # this run's own: never removed
    "dvhx-pg-audit-11111111": "2026-11-27T14:00:00.5Z",         # four hours old: left by a run that was ended
    "dvhx-pg-audit-22222222": "2026-11-27T17:30:00Z",           # half an hour old: another lane, running now
    "dvhx-pg-audit-33333333": "",                               # Docker does not say: kept
    "dvhx-pg-audit-4444444z": "2026-11-27T10:00:00Z",           # not eight hex digits: not one of these
    "dvhx-pg-audit": "2026-11-27T10:00:00Z",                    # the old fixed name: not one of these
    "x-dvhx-pg-audit-55555555": "2026-11-27T10:00:00Z",         # Docker's name filter matches anywhere
    "dvhx-pg-audit-66666666-copy": "2026-11-27T10:00:00Z",
}


@pytest.fixture
def docker(monkeypatch):
    calls = []

    def run(argv, **_kw):
        calls.append(argv[1:])
        if argv[1] == "ps":
            return SimpleNamespace(stdout="\n".join(CREATED), returncode=0)
        if argv[1] == "inspect":
            return SimpleNamespace(stdout=CREATED[argv[-1]] + "\n", returncode=0)
        return SimpleNamespace(stdout="", returncode=0)
    monkeypatch.setattr(subprocess, "run", run)
    return calls


def test_only_a_container_of_this_kind_left_long_enough_ago_is_removed(docker):
    assert tp.reclaim_stale(MINE, now=NOW) == ["dvhx-pg-audit-11111111"]
    assert [c for c in docker if c[0] == "rm"] == [["rm", "-f", "-v", "dvhx-pg-audit-11111111"]]
    assert ["ps", "-a", "--filter", "name=dvhx-pg-audit-", "--format", "{{.Names}}"] in docker


def test_without_docker_nothing_is_removed_and_nothing_fails(monkeypatch):
    def missing(argv, **_kw):
        raise FileNotFoundError("docker")
    monkeypatch.setattr(subprocess, "run", missing)
    assert tp.reclaim_stale(MINE, now=NOW) == []


def test_every_throwaway_postgres_is_removed_with_its_anonymous_volume():
    """The postgres image keeps its data in an anonymous volume, which `docker rm -f` leaves behind: one more volume
    on the host for each module and run. Each module that starts its own container removes it with `-v`."""
    here = Path(__file__).resolve()
    starts = [p for p in sorted(here.parent.glob("*.py"))
              if p != here and '"--name", _PG_NAME' in p.read_text(encoding="utf-8")]
    assert len(starts) >= 30, [p.name for p in starts]
    for path in starts:
        text = path.read_text(encoding="utf-8")
        assert '["docker", "rm", "-f", "-v", _PG_NAME]' in text, path.name
        assert '["docker", "rm", "-f", _PG_NAME]' not in text, path.name
