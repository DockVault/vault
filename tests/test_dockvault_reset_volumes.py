"""Reset, and setup's "destroy this data", say the data is gone only once it is. From Docker Compose 5.7 on,
`docker compose down -v` keeps every volume Compose did not create (those a restore made), prints "Skipped" and answers
0: the tool said "destroyed" with the database, the files and the keys all still in Docker."""
import argparse
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import dockvault as dv  # noqa: E402

PREFIX = "dvresetset"
MINE = list(dv.set_volume_names(PREFIX).values())
OTHERS = list(dv.set_volume_names(PREFIX + "-2").values()) + ["someone_vault_pg_data"]


class _Docker:
    """Docker with volumes, and a Compose that keeps the ones it did not make."""

    def __init__(self, made_by_compose=(), in_use=(), silent=False):
        self.volumes = set(MINE + OTHERS)
        self.made_by_compose, self.in_use, self.silent = set(made_by_compose), set(in_use), silent
        self.removals = []

    def __call__(self, cmd, **kw):
        out, code = "", 0
        if "down" in cmd and "-v" in cmd:
            self.volumes -= self.made_by_compose
        elif cmd[:3] == ["docker", "volume", "ls"]:
            out, code = ("", 1) if self.silent else ("\n".join(sorted(self.volumes)), 0)
        elif cmd[:3] == ["docker", "volume", "rm"]:
            self.removals.append(cmd[3:])
            code = 1 if self.in_use & set(cmd[3:]) else 0
            self.volumes -= set(cmd[3:]) - self.in_use
        return subprocess.CompletedProcess(cmd, code, stdout=out, stderr="")


def _tool(tmp_path, monkeypatch, docker):
    (tmp_path / ".env").write_text("VAULT_VOLUME_PREFIX=%s\n" % PREFIX, encoding="utf-8")
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "flush_stdin", lambda: None)
    monkeypatch.setattr(dv, "confirm", lambda *a, **k: True)
    monkeypatch.setattr(dv.subprocess, "run", docker)
    return dv.DockVault(dv.Palette(False), root=str(tmp_path))


def _reset(tool):
    """Whether Reset went through: it ends the run with an error where it did not."""
    try:
        tool.reset(argparse.Namespace(non_interactive=True, confirm=True))
    except SystemExit:
        return False
    return True


def _destroy(tool):
    return tool._destroy_data(MINE[0])


def _said(capsys):
    said = capsys.readouterr()
    return " ".join((said.out + said.err).split())


BOTH = pytest.mark.parametrize("ask", [_reset, _destroy], ids=["reset", "setup"])


@BOTH
@pytest.mark.parametrize("made", [[], MINE[:2], MINE], ids=["a restore's", "some a restore's", "compose's own"])
def test_what_compose_left_of_the_set_is_removed_by_name_and_nothing_else(tmp_path, monkeypatch, ask, made):
    docker = _Docker(made_by_compose=made)
    assert ask(_tool(tmp_path, monkeypatch, docker)) is True
    assert docker.volumes == set(OTHERS), "the set's volumes are gone, every other volume stays"
    assert docker.removals == ([[v for v in MINE if v not in made]] if made != MINE else [])


@BOTH
@pytest.mark.parametrize("docker, why", [
    (_Docker(made_by_compose=MINE[1:], in_use=MINE[:1]), "Docker still has %s" % MINE[0]),
    (_Docker(made_by_compose=MINE, silent=True), "Docker did not say whether the set's volumes are gone"),
], ids=["one is in use", "docker does not answer"])
def test_data_that_may_still_be_there_is_not_called_destroyed(tmp_path, monkeypatch, capsys, ask, docker, why):
    """The .env stays where it is: it alone opens what is left."""
    tool = _tool(tmp_path, monkeypatch, docker)
    assert ask(tool) is False
    said = _said(capsys)
    assert why in said and "NOT all destroyed" in said, said
    assert "Set '%s' destroyed." % PREFIX not in said and "Destroyed the old data" not in said
    assert (tmp_path / ".env").exists() and not list(tmp_path.glob(".env.removed-*"))


@pytest.mark.docker
def test_volumes_docker_made_are_removed_live(tmp_path):
    prefix = "dvreset" + uuid.uuid4().hex[:10]
    names = list(dv.set_volume_names(prefix).values())
    other = prefix + "x_vault_pg_data"
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    try:
        for name in names + [other]:
            subprocess.run(["docker", "volume", "create", name], check=True, capture_output=True, timeout=60)
        assert dv.set_volumes_left(prefix) == names
        assert tool._remove_volumes_left(prefix) is None
        assert dv.set_volumes_left(prefix) == [] and dv.volume_exists(other)
    finally:
        for name in names + [other]:
            subprocess.run(["docker", "volume", "rm", name], capture_output=True, timeout=60)
