"""dockvault.py stops and removes the containers of DockVault and no others. It gave `docker compose up` and `down`
--remove-orphans, which removes every container of the project that is in none of the files the command names: a reverse
proxy an operator had added with an override file was gone after an update, without a word."""
import argparse
import ast
import os
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import dockvault as dv  # noqa: E402

unit = pytest.mark.unit


def _services(path):
    text = path.read_text(encoding="utf-8")
    block = re.split(r"^services:\s*$", text, maxsplit=1, flags=re.M)[1]
    block = re.split(r"^[a-z]", block, maxsplit=1, flags=re.M)[0]
    return set(re.findall(r"^  ([a-z][a-z0-9_-]*):", block, flags=re.M))


class _Docker:
    """Docker with containers of one project, as (service, name, state); what it is asked to do is kept."""

    def __init__(self, *containers, silent=False, stuck=(), folder="", mounts=()):
        self.containers, self.silent, self.stuck, self.asked = list(containers), silent, set(stuck), []
        self.folder = folder                    # where Compose noted that they were started from
        self.mounts = mounts                    # the volumes of the database's container

    def __call__(self, cmd, **kw):
        self.asked.append(cmd)
        out, code = "", 0
        if cmd[:3] == ["docker", "ps", "-a"]:
            out, code = "\n".join("\t".join(c) for c in self.containers), int(self.silent)
        elif cmd[:3] == ["docker", "ps", "--filter"]:
            out = "\n".join("%s\t%s" % (c[0], self.folder) for c in self.containers
                            if c[2] == "running" or cmd[-1] == "-a")
            code = int(self.silent)
        elif cmd[:2] == ["docker", "inspect"]:
            out = " ".join(self.mounts)
        elif cmd[:2] == ["docker", "rm"]:
            code = int(cmd[-1] in self.stuck)
            self.containers = [c for c in self.containers if c[1] != cmd[-1] or code]
        elif "down" in cmd:
            # Compose knows the services of the files it is given: the relay's and the media server's only while their
            # file is named.
            known = set(dv.OWN_SERVICES) - {service for service, file in (("call-relay", "call-relay"),
                                                                          ("call-media", "media-server"))
                                            if not any(file in word for word in cmd)}
            self.containers = [c for c in self.containers if c[0] not in known or c[1] in self.stuck]
        return subprocess.CompletedProcess(cmd, code, stdout=out, stderr="")

    def composed(self):
        """The Compose commands, from their first word after the files on."""
        return [cmd[len(cmd) - 1 - cmd[::-1].index("-f") + 2:] if "rm" not in cmd else cmd[cmd.index("--profile"):]
                for cmd in self.asked if cmd[:2] == ["docker", "compose"]]


CADDY = ("caddy", "proxy-caddy-1", "running")
RELAY = ("call-relay", "vault-call-relay", "running")
MEDIA = ("call-media", "vault-call-media", "running")
VAULT = ("vault", "vault", "running")
LEFT = "Left running: caddy. It is in this project, but not part of DockVault."


def _tool(tmp_path, monkeypatch, docker, env="COMPOSE_PROFILES=combined\n"):
    (tmp_path / ".env").write_text(env, encoding="utf-8")
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv.subprocess, "run", docker)
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_refuse_what_the_vault_refuses", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_ensure_internal_tls", lambda *a, **k: True)
    return tool


def _down(tool):
    tool.down(argparse.Namespace(yes=True, lock=False, non_interactive=True))


@unit
def test_the_tool_knows_every_service_of_its_compose_files():
    """A service missing here would be left behind when it is no longer selected, and named as somebody else's."""
    here = set().union(*(_services(path) for path in (ROOT / "deploy").glob("docker-compose*.yml")))
    assert "vault" in here and here <= set(dv.OWN_SERVICES), here - set(dv.OWN_SERVICES)


@unit
def test_no_command_of_the_tool_asks_compose_to_remove_what_it_does_not_know():
    source = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    assert '"--remove-orphans"' not in source and "'--remove-orphans'" not in source
    for name in ("README.md", "deploy/docker-compose.secure.yml"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert not [line for line in text.splitlines() if "docker compose" in line and "--remove-orphans" in line], name


@unit
@pytest.mark.parametrize("given", [None, {"PATH": "/bin", "COMPOSE_REMOVE_ORPHANS": "true"}])
def test_compose_is_told_to_leave_them_whatever_the_shell_says(tmp_path, monkeypatch, given):
    """COMPOSE_REMOVE_ORPHANS, in the shell or in .env, makes a plain `up` remove them; the process's own word wins."""
    monkeypatch.setenv("COMPOSE_REMOVE_ORPHANS", "true")
    seen = []
    tool = _tool(tmp_path, monkeypatch, lambda cmd, **kw: seen.append(kw["env"]) or subprocess.CompletedProcess(cmd, 0))
    tool._run_dc("ps", **({"env": given} if given else {}))
    assert seen[0]["COMPOSE_REMOVE_ORPHANS"] == "0" and seen[0]["COMPOSE_IGNORE_ORPHANS"] == "1"
    assert seen[0]["PATH"] == (given or os.environ)["PATH"]


@unit
def test_an_offline_test_never_sees_a_deployment_of_the_host_it_runs_on(tmp_path):
    """The tool stops and removes by name what its project's list shows. Nothing here stands in for Docker: conftest.py
    answers for it as a host where none of the vault exists, so a test cannot take a container from a real one."""
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=combined\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    assert not tool._project_containers() and tool._unnamed() == []


@unit
def test_the_project_is_the_one_compose_works_out():
    assert dv.compose_project({}, {}) == dv.DEFAULT_PROJECT
    assert dv.compose_project({"COMPOSE_PROJECT_NAME": "mine"}, {}) == "mine"
    assert dv.compose_project({"COMPOSE_PROJECT_NAME": "mine"}, {"COMPOSE_PROJECT_NAME": "shell"}) == "shell"


@unit
def test_the_projects_containers_are_read_with_their_state():
    docker = _Docker(VAULT, ("caddy", "c", "exited"), ("", "by-hand", "paused"))
    assert dv.project_containers("p", run=docker) == [("vault", "vault", True), ("caddy", "c", False),
                                                     ("", "by-hand", True)]
    assert "label=com.docker.compose.project=p" in docker.asked[0]
    assert dv.project_containers("p", run=_Docker(silent=True)) is None


KEYS = "ENCRYPTION_KEY=%s\nVAULT_DB_PASSWORD=%s\n"
MINE, THEIRS = KEYS % ("k1", "p1"), KEYS % ("k2", "p2")
COMMANDS = ("setup", "start", "restart", "stop", "down", "update", "reset")


def _beside(tmp_path, monkeypatch, theirs=THEIRS, name=".env", mine=MINE, state="running"):
    """This folder's tool, and a vault that another folder's tool started."""
    here, there = tmp_path / "here", tmp_path / "there"
    here.mkdir()
    there.mkdir()
    if theirs is not None:
        (there / name).write_text(theirs, encoding="utf-8")
    docker = _Docker(("vault", "vault", state), folder=str(there))
    return _tool(here, monkeypatch, docker, env=mine), docker, there


@unit
@pytest.mark.parametrize("command", COMMANDS)
def test_a_vault_that_runs_from_another_folder_is_left_alone(tmp_path, monkeypatch, capsys, command):
    """It was called "a previous deployment": setup offered to put another in its place or to delete its data, and stop
    and down took it away. Mutation: _refuse_beside_another left out of the command."""
    tool, docker, there = _beside(tmp_path, monkeypatch)
    before = sorted(p.name for p in Path(tool.root).iterdir())
    with pytest.raises(SystemExit) as ended:
        getattr(tool, command)(argparse.Namespace(yes=True, lock=False, non_interactive=True, confirm=True))
    said = capsys.readouterr().out
    assert ended.value.code == 1 and str(there) in said and "previous deployment" not in said
    assert "reset" not in said.replace("so reset here", "") and "down" not in said.replace("so down here", "")
    assert docker.containers and docker.composed() == []
    assert not [cmd for cmd in docker.asked if cmd[1] in ("stop", "rm", "volume", "run")], docker.asked
    assert sorted(p.name for p in Path(tool.root).iterdir()) == before
    assert (Path(tool.root) / ".env").read_text(encoding="utf-8") == MINE


@unit
@pytest.mark.parametrize("command, args", [("backup", {"backup_action": "restore", "force": True}),
                                           ("volumes", {"volume_action": "repoint", "target_prefix": "x"}),
                                           ("tls", {"tls_action": "renew"}), ("tls", {"tls_action": "off"}),
                                           ("logs", {"enable": True}), ("storage", {"set_gb": 7}),
                                           ("audit", {"audit_action": "change-key"})])
def test_a_command_that_ends_in_a_start_is_refused_beside_it_before_it_changes_anything(tmp_path, monkeypatch, capsys,
                                                                                       command, args):
    """With --force a restore stopped the running vault, and could write a backup over its volumes; a repoint stopped
    it, and the others put this folder's own vault in its place. Mutation: _refuse_beside_another left out of one."""
    tool, docker, there = _beside(tmp_path, monkeypatch)
    monkeypatch.setattr(tool, "_volumes_overview", lambda *a, **k: None, raising=False)
    here = {p.name: p.read_bytes() for p in Path(tool.root).iterdir() if p.is_file()}
    with pytest.raises(SystemExit) as ended:
        getattr(tool, command)(argparse.Namespace(non_interactive=True, bundle_dir=str(tmp_path / "none"), **args))
    said = capsys.readouterr().out
    assert ended.value.code == 1 and str(there) in said and "backup bundle not found" not in said, said
    assert "so a start here" not in said                            # refused by the command itself, not by the backstop
    assert docker.containers and [c for c in docker.composed() if c[0] != "exec"] == []     # storage asks for figures
    assert {p.name: p.read_bytes() for p in Path(tool.root).iterdir() if p.is_file()} == here


@unit
def test_the_stack_is_never_recreated_beside_it_whatever_asked(tmp_path, monkeypatch, capsys):
    """False, so that the command says or puts back what it changed before (a key change keeps the old key)."""
    tool, docker, there = _beside(tmp_path, monkeypatch)
    assert tool._recreate_stack(build=False) is False
    said = capsys.readouterr().out
    assert str(there) in said and "Nothing was changed" not in said and docker.containers and docker.composed() == []
    monkeypatch.setattr(dv, "running_folders", lambda *a, **k: None)
    assert tool._recreate_stack(build=False) is False
    said = capsys.readouterr().out
    assert "did not say" in said and "Nothing was changed" not in said and docker.composed() == []


@unit
def test_no_command_reaches_a_container_without_asking():
    """Every public command, followed through what it calls: a new one that starts, stops or removes a container, or
    runs something inside one, is red here. status only shows, and says whose they are."""
    text = Path(dv.__file__).read_text(encoding="utf-8")
    tool = next(n for n in ast.parse(text).body if isinstance(n, ast.ClassDef) and n.name == "DockVault")
    source = {n.name: ast.get_source_segment(text, n) for n in tool.body if isinstance(n, ast.FunctionDef)}
    calls = {name: set(re.findall(r"self\.(\w+)\(", code)) & set(source) for name, code in source.items()}
    acts = {name for name, code in source.items()
            if re.search(r'_run_dc\([^\n]*\n?[^\n]*"(up|stop|down|restart|rm|kill|exec|pause|unpause)"', code)
            or re.search(r'"docker", "(stop|rm|restart|start|kill|exec|cp)"', code)
            or re.search(r"\b(un)?tar_volume\(|\bclear_volume\(", code)}
    asks = {name for name, code in source.items() if re.search(r"self\._(refuse_)?beside_another\(", code)}
    assert {"_compose_down", "stop"} <= acts and {"setup", "_recreate_stack"} <= asks

    def reached(name, seen):
        if name in asks or name in seen:
            return []
        seen.add(name)
        return [name] if name in acts else next(([name] + way for way in (reached(c, seen) for c in calls[name]) if way), [])
    assert [way for way in (reached(n, set()) for n in sorted(source) if n[0] != "_" and n != "status")
            if way] == []


# What every command does while another folder's vault runs here. ASKS: refused before anything is changed, asked or
# shown. SHOWS: it only shows, and says first whose containers those are. HERE: it is about this folder's own files (the
# reason beside it), and reaches no container.
ASKS, SHOWS, HERE = "asks", "shows", "here"
BESIDE = {
    "setup --non-interactive": ASKS, "start": ASKS, "stop": ASKS, "down --yes": ASKS, "restart": ASKS,
    "reset --confirm --non-interactive": ASKS, "update --tag v0.40.0 --yes --non-interactive": ASKS,
    "update --tag v0.40.0 --dry-run --non-interactive": ASKS,
    "status": SHOWS,
    "lock": HERE,                                                       # seals this folder's .env
    "unlock": HERE,                                                     # opens it
    "change-passphrase": HERE,                                          # gives its seal another passphrase
    "backup --action backup --non-interactive": ASKS, "backup --action restore --force --non-interactive": ASKS,
    "backup --action list": HERE,                                       # reads the backup folders
    "volumes --action repoint --target-prefix x --non-interactive": ASKS,
    "volumes --action reuse --non-interactive": SHOWS,
    "volumes --action new --non-interactive": SHOWS,                    # and writes a .env here; nothing starts
    "storage --set-gb 7 --non-interactive": ASKS, "storage --non-interactive": SHOWS,
    "memory --for team --non-interactive": ASKS, "memory --non-interactive": SHOWS,
    "logs --enable --non-interactive": ASKS,
    "logs --non-interactive": HERE,                                     # shows two lines of .env
    "verify-web https://127.0.0.1:1 --list none.json": HERE,            # asks the address it is given, and prints it
    "tls status": SHOWS, "tls on": ASKS, "tls off": ASKS, "tls renew": ASKS,
    **{"accounts --non-interactive --action " + action: ASKS for action, _ in dv.ACCOUNT_ACTIONS},
    **{"cases --non-interactive --action " + action: ASKS for action, _ in dv.CASE_ACTIONS},
    **{"admin --non-interactive " + action: ASKS for action in ("start", "stop", "status", "account", "access")},
    **{"audit " + action: ASKS for action in (
        "verify", "acknowledge", "rekey", "after-record", "accept-database-head", "accept-restore",
        "acknowledge-removed-before", "change-key", "unarchive", "compact", "retention")},
    "crypto inventory": ASKS, "tripwire --non-interactive test": ASKS,
}


def _parsed(line):
    return dv.build_parser().parse_args(line.split())


def _action(args):
    """The part of a command that says what it does: ``backup --action list`` is not ``backup --action restore``."""
    return next((v for k, v in sorted(vars(args).items()) if k.endswith("_action") and v), None)


@unit
def test_every_command_is_in_the_list_of_what_it_does_beside_another_vault():
    """A new command, or a new action of one, is red here until somebody has said what it does then."""
    known = {(args.command, _action(args)) for args in map(_parsed, BESIDE)}
    sub = next(a for a in dv.build_parser()._actions if isinstance(a, argparse._SubParsersAction))
    there = {(name, choice) for name, parser in sub.choices.items()
             for choices in [[c for a in parser._actions if a.dest.endswith("_action") for c in a.choices or ()]]
             for choice in choices or [None]}
    assert set(sub.choices) == {key for key, _label in dv.MENU} and there == known


@unit
@pytest.mark.parametrize("line", BESIDE)
def test_what_each_command_does_while_another_folders_vault_runs(tmp_path, monkeypatch, capsys, line):
    """A backup saved that vault's data beside this folder's .env, whose keys do not open it, and said that it was made;
    accounts reset a password there, and audit said that vault's log was in order. Mutation: any one command without its
    line."""
    tool, docker, there = _beside(tmp_path, monkeypatch)
    here = {p.name: p.read_bytes() for p in Path(tool.root).iterdir() if p.is_file()}
    monkeypatch.setenv("DOCKVAULT_BACKUP_DIR", str(tmp_path / "backups"))
    asked = []

    def answer(what):
        def given(*a, **k):
            asked.append(a)
            assert len(asked) < 9, "it goes on asking: %s" % asked[-1:]
            return what
        return given
    for place, what in (("builtins.input", ""), ("dockvault.ask", ""), ("dockvault.confirm", False),
                        ("getpass.getpass", "Throwaway-Pass-125!x")):
        monkeypatch.setattr(place, answer(what))
    args, code = _parsed(line), 0
    try:
        tool.handler(args.command)(args)
    except SystemExit as ended:
        code = ended.code
    said, does = capsys.readouterr().out, BESIDE[line]
    reached = [cmd for cmd in docker.asked if cmd[:2] == ["docker", "compose"]
               or cmd[1] in "exec run cp stop rm start restart pause kill".split()]
    if does is ASKS:
        assert code == 1 and "from another folder, %s." % there in said and "Nothing was changed" in said, said
        reached = [cmd for cmd in reached if args.command != "storage" or not {"exec", "ps"} & set(cmd)]   # its figures
        assert "so a start here" not in said and not asked and not reached
        assert {p.name: p.read_bytes() for p in Path(tool.root).iterdir() if p.is_file()} == here
    elif does is SHOWS:
        assert said.lstrip().startswith("The vault on this computer runs from another folder, %s." % there), said
        assert not [cmd for cmd in reached if not {"exec", "ps"} & set(cmd)], reached
    else:
        assert str(there) not in said and not reached


@unit
@pytest.mark.parametrize("command", ["accounts", "admin", "cases", "crypto", "audit", "tripwire", "backup"])
def test_the_menu_is_refused_before_it_asks_for_a_name_or_a_password(tmp_path, monkeypatch, capsys, command):
    tool, _docker, there = _beside(tmp_path, monkeypatch)
    asked = []
    monkeypatch.setattr("builtins.input", lambda *a: asked.append(a) or "1")
    monkeypatch.setattr(dv, "ask", lambda *a, **k: asked.append(a) or "1")
    monkeypatch.setattr(dv, "confirm", lambda *a, **k: asked.append(a) or True)
    with pytest.raises(SystemExit):
        tool.handler(command)()
    assert str(there) in capsys.readouterr().out and len(asked) == (command == "backup")       # backup, restore or list


@unit
@pytest.mark.parametrize("how, refused", [("another set's .env", True), ("copied with its .env", False),
                                          ("another volume", False)])
def test_a_backup_does_not_take_a_stopped_vaults_data_for_this_folders(tmp_path, monkeypatch, capsys, how, refused):
    """Stopped, nothing runs that the refusal above would see, and the data is as much the other folder's. Mutation:
    _do_backup without _stopped_elsewhere."""
    tool, docker, there = _beside(tmp_path, monkeypatch, state="exited",
                                  theirs=MINE if how.startswith("copied") else THEIRS)
    docker.mounts = ["y_vault_pg_data" if how == "another volume" else "%s_vault_pg_data" % dv.DEFAULT_PROJECT]
    folder = tmp_path / "backups"
    with pytest.raises(SystemExit):                                     # without a refusal: no volume to save here
        tool.backup(_parsed("backup --action backup --non-interactive --backup-dir %s" % folder))
    said = capsys.readouterr().out
    assert ("that of the vault in %s, which is stopped now" % there in said) is refused, said
    assert ("Backup will be written" in said) is not refused and folder.exists() is not refused


@unit
def test_docker_that_does_not_answer_is_not_taken_for_nothing_runs(tmp_path, monkeypatch, capsys):
    tool, docker, _there = _beside(tmp_path, monkeypatch)
    monkeypatch.setattr(dv, "running_folders", lambda *a, **k: None)
    with pytest.raises(SystemExit):
        tool.stop(argparse.Namespace())
    assert "did not say" in capsys.readouterr().out and docker.containers

    def slow(cmd, **k):
        raise subprocess.TimeoutExpired(cmd, 30)
    monkeypatch.undo()
    assert dv.running_folders("x", run=slow) is None


@unit
def test_setup_in_a_new_folder_stops_before_it_writes_a_env(tmp_path, monkeypatch):
    tool, docker, _there = _beside(tmp_path, monkeypatch)
    (Path(tool.root) / ".env").unlink()
    with pytest.raises(SystemExit):
        tool.setup(argparse.Namespace(non_interactive=True))
    assert not list(Path(tool.root).iterdir()) and docker.composed() == []


@unit
@pytest.mark.parametrize("how, stands_apart", [
    ("another set's .env", True), ("a sealed .env", True), ("no .env: moved from there", False),
    ("the same keys: copied from there", False), ("one of the two keys", True), ("not running", False), ("this folder", False)])
def test_which_folder_counts_as_another_one(tmp_path, monkeypatch, how, stands_apart):
    """A folder that was moved or copied manages its vault as before."""
    more = {"a sealed .env": {"name": ".env.enc"}, "no .env: moved from there": {"theirs": None},
            "the same keys: copied from there": {"theirs": "WEB_HOST_PORT=8443\n" + MINE},
            "one of the two keys": {"theirs": KEYS % ("k1", "p2")}, "not running": {"state": "exited"}}.get(how, {})
    tool, docker, there = _beside(tmp_path, monkeypatch, **more)
    if how == "this folder":
        docker.folder = tool.root + os.sep
    assert tool._runs_from_elsewhere() == (str(there) if stands_apart else None)
    if how != "not running" and not stands_apart:
        _down(tool)
        assert not docker.containers


@unit
def test_a_folder_this_account_may_not_look_into_counts_as_another_one(tmp_path, monkeypatch, capsys):
    """A vault set up by root in /root was taken for a moved one, and a second person's stop took it down. Mutation:
    os.path.exists for file_is_there."""
    tool, docker, there = _beside(tmp_path, monkeypatch, theirs=None)
    look = os.stat

    def closed(path, *a, **k):
        if str(path).startswith(str(there) + os.sep):
            raise PermissionError(13, "Permission denied")
        return look(path, *a, **k)
    monkeypatch.setattr(dv.os, "stat", closed)
    assert tool._runs_from_elsewhere() == str(there)
    with pytest.raises(SystemExit):
        tool.stop(argparse.Namespace())
    assert str(there) in capsys.readouterr().out and docker.containers and docker.composed() == []


@unit
def test_a_folder_noted_by_windows_or_by_wsl_is_looked_for_under_this_systems_name(tmp_path, monkeypatch):
    """Docker Desktop runs both. A path the other system wrote is never "gone" because it has no such name here."""
    here = dv.folder_from_here
    assert here("/mnt/c/Users/alice/vault", windows=True) == "C:\\Users\\alice\\vault"
    assert here("C:\\vault", windows=True) == "C:\\vault" and here("/home/ada/vault", windows=True) is None
    assert here("/srv/vault", windows=False) == "/srv/vault"
    monkeypatch.setattr(dv.os.path, "isdir", lambda path: path == "/mnt/c")
    assert here("C:\\Users\\alice\\vault", windows=False) == "/mnt/c/Users/alice/vault"
    assert here("D:\\vault", windows=False) is None
    monkeypatch.undo()
    tool, docker, there = _beside(tmp_path, monkeypatch, theirs=None)
    assert tool._runs_from_elsewhere() is None
    monkeypatch.setattr(dv, "folder_from_here", lambda folder: None)
    assert tool._runs_from_elsewhere() == str(there)


@unit
@pytest.mark.parametrize("state, said", [("running", "of the vault that is running now"),
                                         ("exited", "from a previous deployment")])
def test_the_data_of_a_running_vault_is_not_called_a_previous_deployments(tmp_path, monkeypatch, capsys, state, said):
    tool = _tool(tmp_path, monkeypatch, _Docker(("vault", "vault", state)))
    monkeypatch.setattr(dv, "ask", lambda *a, **k: "5")
    assert tool._resolve_existing_volume({}, "x_vault_pg_data", ()) is False
    assert said in capsys.readouterr().out


@unit
@pytest.mark.parametrize("how, named", [
    ("stopped", True), ("sealed", True), ("no .env there", False), ("another volume", False), ("this folder", False)])
def test_the_data_of_a_stopped_vault_is_named_by_its_folder(tmp_path, monkeypatch, capsys, how, named):
    """After a restart of the server, or stopped for an update: it was "from a previous deployment", and the question
    before its data is deleted did not say whose it is. Mutation: either sentence without _stopped_elsewhere."""
    more = {"sealed": {"name": ".env.enc"}, "no .env there": {"theirs": None}}.get(how, {})
    tool, docker, there = _beside(tmp_path, monkeypatch, state="exited", **more)
    vol = "%s_vault_pg_data" % dv.volume_prefix(tool._load_env())
    docker.mounts = ["y_vault_pg_data" if how == "another volume" else vol]
    if how == "this folder":
        docker.folder = tool.root
    asked, answers = [], iter("45")
    monkeypatch.setattr(dv, "ask", lambda *a, **k: next(answers))
    monkeypatch.setattr(dv, "confirm", lambda question, *a, **k: asked.append(question) or False)
    assert tool._resolve_existing_volume(tool._load_env(), vol, ()) is False
    said = capsys.readouterr().out
    assert ("Found the data of the vault in %s, which is stopped now" % there in said) is named
    assert ("previous deployment" in said) is not named
    assert len(asked) == 1 and vol in asked[0] and (str(there) in asked[0]) is named
    assert docker.containers and not [cmd for cmd in docker.asked if "down" in cmd]


@unit
def test_a_start_removes_the_other_layout_by_name_and_leaves_the_operators_own(tmp_path, monkeypatch, capsys):
    docker = _Docker(VAULT, CADDY)
    tool = _tool(tmp_path, monkeypatch, docker)
    assert tool._recreate_stack(build=False) is True
    assert docker.composed() == [["--profile", "split", "rm", "-s", "-f", "vault-api", "vault-sftp"],
                                 ["up", "-d", "--force-recreate"]]
    assert not [cmd for cmd in docker.asked if cmd[:2] in (["docker", "stop"], ["docker", "rm"])]
    assert tool._recreate_stack(build=False) is True
    assert capsys.readouterr().out.count(LEFT) == 1                 # said once, whatever the command does


@unit
@pytest.mark.parametrize("line, kept", [("%s=on\n", True), ("%s=off\n", False), ("", False)])
@pytest.mark.parametrize("word, one, other", [("CALL_RELAY", RELAY, MEDIA), ("CALL_MEDIA", MEDIA, RELAY)])
def test_a_start_removes_what_env_no_longer_runs_and_only_that(tmp_path, monkeypatch, capsys, word, one, other, line,
                                                               kept):
    """The call relay and the media server for group calls: with their word off their file is not named any more, so no
    Compose command reaches their container. Each goes by its own word, and the person is told."""
    runs = {"CALL_RELAY": "CALL_MEDIA=on\n", "CALL_MEDIA": "CALL_RELAY=on\n"}[word]
    docker = _Docker(VAULT, one, other)
    tool = _tool(tmp_path, monkeypatch, docker, "COMPOSE_PROFILES=combined\n" + runs + (line and line % word))
    assert tool._recreate_stack(build=False) is True
    said = capsys.readouterr().out
    assert (one in docker.containers) is kept and other in docker.containers
    assert (["docker", "stop", one[1]] in docker.asked) is not kept
    assert ("Removed the container %s: .env no longer runs " % one[1] in said) is not kept
    assert (word in said) is not kept and "Left running" not in said


@unit
@pytest.mark.parametrize("one", [RELAY, MEDIA])
def test_a_start_that_cannot_remove_its_own_leftover_does_not_go_on(tmp_path, monkeypatch, capsys, one):
    docker = _Docker(VAULT, one, stuck=[one[1]])
    assert _tool(tmp_path, monkeypatch, docker)._recreate_stack(build=False) is False
    assert not [cmd for cmd in docker.composed() if cmd[0] == "up"]
    said = capsys.readouterr().out
    assert "The container %s is no longer part of this deployment" % one[1] in said and "Removed" not in said


@unit
def test_down_takes_both_layouts_and_names_what_it_left(tmp_path, monkeypatch, capsys):
    docker = _Docker(VAULT, ("vault-api", "vault-api", "exited"), RELAY, MEDIA, CADDY, ("shop", "shop-1", "exited"))
    _down(_tool(tmp_path, monkeypatch, docker))
    said = capsys.readouterr().out
    assert docker.composed() == [["--profile", "combined", "--profile", "split", "down"]]
    assert docker.containers == [CADDY, ("shop", "shop-1", "exited")]
    assert "Stopped and removed" in said and LEFT in said and "shop" not in said


@unit
def test_down_does_not_say_the_secrets_are_gone_while_a_container_holds_them(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, monkeypatch, _Docker(VAULT, CADDY, stuck=["vault"]))
    with pytest.raises(SystemExit) as stopped:
        _down(tool)
    said = capsys.readouterr().out
    assert stopped.value.code == 1 and "Not all of it was removed: vault." in said and "Stopped and removed" not in said
    _down(_tool(tmp_path, monkeypatch, _Docker(silent=True)))
    said = capsys.readouterr().out
    assert "Docker did not say whether every container is gone" in said and "Stopped and removed" not in said


@unit
def test_stop_stops_both_layouts_and_what_env_no_longer_runs(tmp_path, monkeypatch, capsys):
    docker = _Docker(VAULT, RELAY, MEDIA, CADDY)
    _tool(tmp_path, monkeypatch, docker).stop()
    assert docker.composed() == [["--profile", "combined", "--profile", "split", "stop"]]
    assert ["docker", "stop", "vault-call-relay", "vault-call-media"] in docker.asked
    assert LEFT in capsys.readouterr().out


# ---- with Docker ----------------------------------------------------------------------------------------------------

real = [pytest.mark.unit, pytest.mark.docker, pytest.mark.timeout(300, method="signal", func_only=True)]
IMAGE = re.search(r"image: (redis:\S+)", (ROOT / "deploy" / "docker-compose.secure.yml").read_text(encoding="utf-8"))[1]
BOX = 'image: "%s", command: ["sleep", "600"], init: true, stop_grace_period: 1s' % IMAGE
APP = {"combined": {"vault"}, "split": {"vault-api", "vault-sftp"}}


class _Project:
    """A small project with the layouts and service names of the shipped files, driven by the real tool, with two
    containers that are not the tool's: caddy, from an override file, and shop, from another stack of the same name."""

    def __init__(self, root):
        self.root, self.name = root, "dvown" + uuid.uuid4().hex[:8]
        lines = ["name: %s" % self.name, "services:",
                 "  vault-db: {%s, volumes: ['vault_pg_data:/data']}" % BOX, "  vault-redis: {%s}" % BOX]
        lines += ["  %s: {%s, profiles: [%s]}" % (service, BOX, layout)
                  for layout in APP for service in sorted(APP[layout])]
        lines += ["volumes:", "  vault_pg_data: {name: '%s_vault_pg_data'}" % self.name]
        (root / "docker-compose.secure.yml").write_text("\n".join(lines) + "\n", encoding="utf-8")
        (root / "deploy").mkdir()
        shutil.copy(ROOT.joinpath(*dv.ADMIN_ON_DEMAND_COMPOSE), root.joinpath(*dv.ADMIN_ON_DEMAND_COMPOSE))
        (root / "own.yml").write_text("services:\n  caddy: {%s, volumes: ['caddy_data:/data', '/unnamed']}\n"
                                      "volumes: {caddy_data: {}}\n" % BOX, encoding="utf-8")
        (root / "relay.yml").write_text("services:\n  call-relay: {%s}\n  call-media: {%s}\n" % (BOX, BOX),
                                        encoding="utf-8")
        (root / "shop").mkdir()
        (root / "shop" / "compose.yml").write_text("name: %s\nservices:\n  shop: {%s, volumes: ['shop_data:/data']}\n"
                                                   "volumes: {shop_data: {}}\n" % (self.name, BOX), encoding="utf-8")

    def env(self, layout, *lines):
        own = ("COMPOSE_PROFILES=%s" % layout, "COMPOSE_PROJECT_NAME=%s" % self.name,
               "VAULT_VOLUME_PREFIX=%s" % self.name)
        (self.root / ".env").write_text("\n".join(own + lines) + "\n", encoding="utf-8")

    def docker(self, *args):
        done = subprocess.run(["docker", *args], cwd=self.root, capture_output=True, text=True, timeout=120,
                              stdin=subprocess.DEVNULL)
        return done.stdout.split()

    def compose(self, *args):
        done = subprocess.run(["docker", "compose", "--env-file", ".env", *args], cwd=self.root, capture_output=True,
                              text=True, timeout=120, stdin=subprocess.DEVNULL)
        assert done.returncode == 0, done.stderr

    def running(self):
        return {service for service, _, up in dv.project_containers(self.name) if up}

    def volumes(self):
        return {name[len(self.name) + 1:] for name in self.docker("volume", "ls", "-q") if name.startswith(self.name)}

    def unnamed(self):
        """caddy's volume without a name: `down -v` removes those of the containers it removes."""
        return self.docker("inspect", "-f", '{{range .Mounts}}{{if eq .Destination "/unnamed"}}{{.Name}}{{end}}{{end}}',
                           "%s-caddy-1" % self.name)[0]

    def fill(self):
        """Everything stands: the layout, a leftover of the other one, a call relay and a media server no longer run
        (CALL_RELAY and CALL_MEDIA are not set), and the two that are not the tool's."""
        base = ("-f", "docker-compose.secure.yml")
        self.compose(*base, "-f", "own.yml", "-f", "relay.yml", "up", "-d")
        self.compose(*base, *dv.BOTH_LAYOUTS, "up", "-d", "--no-recreate")
        self.compose("-f", "shop/compose.yml", "up", "-d")
        assert self.running() == {"vault-db", "vault-redis", "call-relay", "call-media", "caddy",
                                  "shop"}.union(*APP.values())

    def clear(self, *unnamed):
        ids = self.docker("ps", "-aq", "--filter", "label=com.docker.compose.project=%s" % self.name)
        if ids:
            self.docker("rm", "-f", "-v", *ids)
        for volume in self.docker("volume", "ls", "-q"):
            if volume.startswith(self.name + "_") or volume in unnamed:
                self.docker("volume", "rm", volume)
        self.docker("network", "rm", "%s_default" % self.name)


@pytest.fixture
def project(tmp_path):
    if shutil.which("docker") is None or subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
        pytest.skip("no Docker here")
    here = _Project(tmp_path)
    try:
        yield here
    finally:
        here.clear()


def _real_tool(project, monkeypatch):
    tool = dv.DockVault(dv.Palette(False), root=str(project.root))
    monkeypatch.setattr(tool, "_refuse_what_the_vault_refuses", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_ensure_internal_tls", lambda *a, **k: True)
    return tool


def _mark(*marks):
    def on(function):
        for mark in marks:
            function = mark(function)
        return function
    return on


@_mark(*real)
@pytest.mark.parametrize("layout, extra", [("combined", ()), ("split", ("COMPOSE_REMOVE_ORPHANS=true",)),
                                           ("combined", ("ADMIN_SURFACE=on_demand", "ADMIN_HOST_PORT=0"))])
def test_a_start_removes_the_other_layout_and_nothing_else(project, monkeypatch, capsys, layout, extra):
    project.env(layout)
    project.fill()
    project.env(layout, *extra)
    kept = project.docker("ps", "-q", "--filter", "name=%s-caddy-1" % project.name)
    assert _real_tool(project, monkeypatch)._recreate_stack(build=False) is True
    assert project.running() == {"vault-db", "vault-redis", "caddy", "shop"} | APP[layout]
    assert project.docker("ps", "-q", "--filter", "name=%s-caddy-1" % project.name) == kept     # not even made again
    assert "Left running: caddy, shop. They are in this project, but not part of DockVault." in capsys.readouterr().out


@_mark(*real)
def test_down_and_reset_take_their_own_and_nothing_else(project, monkeypatch, capsys):
    """The network stays, since the two still use it, and Compose answers 0 to that. Reset takes the vault's volumes and
    none of theirs, not even one without a name."""
    project.env("combined")
    project.fill()
    unnamed = project.unnamed()
    tool = _real_tool(project, monkeypatch)
    tool.down(argparse.Namespace(yes=True, lock=False, non_interactive=True))
    said = capsys.readouterr().out
    assert project.running() == {"caddy", "shop"} and len(dv.project_containers(project.name)) == 2
    assert "Stopped and removed" in said and "Left running: caddy, shop." in said
    assert project.volumes() == {"vault_pg_data", "caddy_data", "shop_data"}
    assert project.docker("network", "ls", "-q", "--filter", "name=%s_default" % project.name)
    tool = _real_tool(project, monkeypatch)
    assert tool._recreate_stack(build=False) is True
    tool.reset(argparse.Namespace(non_interactive=True, confirm=True))
    said = capsys.readouterr().out
    assert "Set '%s' destroyed." % project.name in said
    assert project.running() == {"caddy", "shop"} and project.volumes() == {"caddy_data", "shop_data"}
    assert unnamed in project.docker("volume", "ls", "-q")


@_mark(*real)
@pytest.mark.parametrize("files", [(), ("-f", "deploy/docker-compose.admin-on-demand.yml")])
def test_the_commands_the_readme_gives_switch_the_layout_without_the_word(project, files):
    """The section "Deployment modes", for whoever runs Compose directly, with and without the second file."""
    section = (ROOT / "README.md").read_text(encoding="utf-8").split("## Deployment modes: combined vs split", 1)[1]
    given = [line.split()[2:] for line in section.split("## Update notifications", 1)[0].splitlines()
             if line.strip().startswith("docker compose ")]
    assert len(given) == 4
    for layout, (remove, up) in (("split", given[:2]), ("combined", given[2:])):
        project.env("combined" if layout == "split" else "split", "ADMIN_HOST_PORT=0")
        project.compose("-f", "docker-compose.secure.yml", "-f", "own.yml", "up", "-d")
        project.env(layout, "ADMIN_HOST_PORT=0")
        project.compose(*remove)
        project.compose(*up[:2], *files, *[word for word in up[2:] if word != "--build"])
        assert project.running() == {"vault-db", "vault-redis", "caddy"} | APP[layout]
