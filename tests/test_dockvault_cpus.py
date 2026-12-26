"""How many of the machine's processor cores a vault may use is a line in .env (VAULT_CPUS, VAULT_SFTP_CPUS). Docker does
not start a container that may use more cores than the machine has: setup and `dockvault.py memory` write what there is,
and a start, a restart and an update say which line to add before anything is pulled, built or stopped. Offline: Docker
is a stand-in, except in the test marked docker, which renders the compose files."""
import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("dockvault_cpus_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

DEFAULTS = {name: default for _key, name, default in dv.CPU_ENV_KEYS}
ONE = "This machine has 1 processor core, and Docker starts no container that may use more: VAULT_CPUS=1 in .env."


class _Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


@pytest.fixture(autouse=True)
def _nothing_of_this_host(monkeypatch):
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)
    monkeypatch.setattr(dv, "machine_memory_mib", lambda run=None: None)
    monkeypatch.setattr(sys, "stdin", None)
    for _key, name, _default in dv.CPU_ENV_KEYS + dv.MEMORY_ENV_KEYS:
        monkeypatch.delenv(name, raising=False)


# ---- the compose files and the documents -----------------------------------------------------------------------------

@pytest.mark.parametrize("name, vaults", [("docker-compose.yml", ["vault-api"]),
                                          ("docker-compose.secure.yml", ["vault", "vault-api"])])
def test_the_compose_files_take_the_cores_from_env_and_todays_figure_without_a_line(name, vaults):
    services = yaml.safe_load((ROOT / "deploy" / name).read_text(encoding="utf-8"))["services"]
    assert {service: body["cpus"] for service, body in services.items() if "cpus" in body} == dict(
        {service: "${VAULT_CPUS:-2.0}" for service in vaults}, **{"vault-sftp": "${VAULT_SFTP_CPUS:-1.0}"})
    assert DEFAULTS == {"VAULT_CPUS": "2.0", "VAULT_SFTP_CPUS": "1.0"}
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    for line, default in DEFAULTS.items():
        assert "\n# %s=%s\n" % (line, default) in example


def test_the_readme_says_the_cores_of_a_hundred_people():
    row = next(line for line in (ROOT / "README.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("| A business of 100"))
    assert "and four cores" in row and dv.CPUS_OF_SIZE == {"hundred": 4}


# ---- a figure ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, cpus", [("1", 1), ("2.0", 2), ("0.5", 0.5), ("0", None), ("0.0", None), ("-1", None),
                                        ("", None), (None, None), ("1e3", None), ("inf", None), ("two", None),
                                        ("1,5", None), ("50%", None)])
def test_a_number_of_cores(text, cpus):
    assert dv.cpus_number(text) == cpus


def test_a_wrong_number_is_said_with_an_example():
    assert dv.cpus_problem("VAULT_CPUS", "0") == \
        "VAULT_CPUS=0 is not a number of processor cores: write for example 1, 1.5 or 2"
    assert dv.cpus_problem("VAULT_CPUS", "4", 2) == "VAULT_CPUS=4 is more than this machine has (2 processor cores)"
    assert dv.cpus_problem("VAULT_CPUS", "2", 2) is None and dv.cpus_problem("VAULT_CPUS", "4") is None
    assert "never closed" in dv.cpus_problem("VAULT_CPUS", None)
    assert dv.cpus_problems({"VAULT_CPUS": "", "VAULT_SFTP_CPUS": "x"}) == [dv.cpus_problem("VAULT_SFTP_CPUS", "x")]


@pytest.mark.parametrize("who, machine, now, cpus", [
    ("family", 1, None, "1"), ("family", 2, None, ""), ("family", None, None, ""), ("as-shipped", 1, None, "1"),
    ("hundred", 1, None, "1"), ("hundred", 2, None, ""), ("hundred", 3, None, "3"), ("hundred", 4, None, "4"),
    ("hundred", 16, None, "4"), ("hundred", None, None, "4"), ("team", 8, "4", ""), ("as-shipped", 8, "4", ""),
    (None, 8, "4", "4"), (None, 2, "4", ""), (None, 1, "1.0", "1.0"), (None, 1, "0.5", "0.5"), (None, 1, None, "1"),
    (None, 8, None, "")])
def test_the_cores_of_a_size_are_held_to_what_the_machine_has(who, machine, now, cpus):
    assert dv.cpus_for(who, machine, now={"VAULT_CPUS": now} if now else None) == {"VAULT_CPUS": cpus}
    split = dv.cpus_for(who, machine, True, {"VAULT_CPUS": now} if now else None)
    assert split == {"VAULT_CPUS": cpus, "VAULT_SFTP_CPUS": ""}


def test_the_machine_is_the_one_docker_runs_on():
    asked = []

    def run(cmd, **_kw):
        asked.append(cmd)
        return _Proc(0, "3\n")
    spec = importlib.util.spec_from_file_location("dockvault_cpus_fresh", ROOT / "dockvault.py")
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    assert fresh.machine_cpus(run) == 3 and asked == [["docker", "info", "--format", "{{.NCPU}}"]]
    assert fresh.machine_cpus(lambda cmd, **k: _Proc(1, "3")) is None
    assert fresh.machine_cpus(lambda cmd, **k: _Proc(0, "")) is None


# ---- what Docker would refuse --------------------------------------------------------------------------------------------

def test_a_container_that_may_use_more_than_there_is_is_named_with_the_line():
    said, lines = dv.cpus_beyond_machine({"vault": {"cpus": 2}, "vault-db": {}, "x": None}, 1, {})
    assert said == ["Docker would not start vault: it may use 2 processor cores, and this machine has 1 processor core."]
    assert lines == {"VAULT_CPUS": "1"}
    said, lines = dv.cpus_beyond_machine({"vault-api": {"cpus": 4.0}, "vault-sftp": {"cpus": "4"}}, 2,
                                         {"VAULT_CPUS": "4", "VAULT_SFTP_CPUS": "4.0"})
    assert len(said) == 2 and lines == {"VAULT_CPUS": "2", "VAULT_SFTP_CPUS": "2"}
    # The figure is not .env's: a compose file of the operator's own gives it, and a line in .env would change nothing.
    said, lines = dv.cpus_beyond_machine({"vault": {"cpus": 3}, "mine": {"cpus": 3}}, 2, {})
    assert lines == {} and said.count("  Its cpus stands in a compose file of your own: write 2 there at most.") == 2


def test_the_limit_of_a_deploy_section_counts_as_well():
    deploy = {"deploy": {"resources": {"limits": {"cpus": "3"}}}}
    said, lines = dv.cpus_beyond_machine({"mine": deploy}, 2, {})
    assert said[0].startswith("Docker would not start mine: it may use 3 processor cores") and lines == {}
    assert dv.cpus_beyond_machine({"mine": deploy, "odd": {"deploy": "x"}}, 3, {}) == ([], {})


@pytest.mark.parametrize("cpus, machine", [(1, 1), (0.5, 1), (2, 2), (2, None), (0, 1), ("", 1), ("x", 1)])
def test_what_docker_starts_is_not_refused(cpus, machine):
    assert dv.cpus_beyond_machine({"vault": {"cpus": cpus}}, machine, {}) == ([], {})


# ---- the tool -----------------------------------------------------------------------------------------------------------

class _Terminal:
    @staticmethod
    def isatty():
        return True


def _tool(tmp_path, monkeypatch, env="", machine=1, own=None, answers=(), yes=None):
    """A tool over ``env`` on a machine with ``machine`` cores. `docker compose config` gives what .env and ``own`` (a
    figure of a compose file of the operator's own) say; what else Docker is asked for is in ``tool.ran``."""
    if env is not None:
        (tmp_path / ".env").write_text("COMPOSE_PROFILES=combined\nDOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.41.0\n"
                                       + env, encoding="utf-8", newline="")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    left, tool.asked, tool.ran = list(answers), [], []

    def run_dc(*args, **_kw):
        tool.ran.append(args[0])
        if args[0] != "config":
            return _Proc(0, "vault\n" if args[0] == "ps" else "")
        line = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8")).get("VAULT_CPUS")
        return _Proc(0, json.dumps({"services": {"vault": {"cpus": own or float(line or 2)}}}))

    def confirm(prompt, pal, default=True):
        tool.asked.append(prompt)
        return default if yes is None else yes
    monkeypatch.setattr(tool, "_run_dc", run_dc)
    monkeypatch.setattr(dv, "machine_cpus", lambda run=None: machine)
    monkeypatch.setattr(dv, "ask", lambda prompt, pal, default=None: left.pop(0) if left else (default or ""))
    monkeypatch.setattr(dv, "confirm", confirm)
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    for name in ("_beside_another", "_refuse_beside_another", "_say_beside_another", "_refuse_incomplete_restore",
                 "_refuse_a_taken_admin_port", "_say_sign_in_address"):
        monkeypatch.setattr(tool, name, lambda *a, **k: None)
    return tool


def _cpus_of(tmp_path):
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    return {name: env[name] for name in DEFAULTS if name in env}


def _args(*argv):
    return dv.build_parser().parse_args(list(argv))


class Reached(Exception):
    """The command went on past the look."""


def _go(tool, monkeypatch, command, *flags):
    """Run ``command``; Reached once it would pull, build or stop something."""
    for name in ("_ensure_release_image", "_running_version", "_build_checkout", "_tear_down_containers"):
        monkeypatch.setattr(tool, name, lambda *a, **k: (_ for _ in ()).throw(Reached(name)))
    if command == "recreate":
        monkeypatch.setattr(dv, "image_start_refusals", lambda *a, **k: (_ for _ in ()).throw(Reached("asked")))
        return tool._recreate_stack(build=False)
    return getattr(tool, command)(_args(command, *flags))


EVERY = ["start", "restart", "update", "recreate"]


@pytest.mark.parametrize("command", EVERY)
def test_one_core_and_no_line_stops_before_anything_is_touched(tmp_path, monkeypatch, capsys, command):
    tool = _tool(tmp_path, monkeypatch)
    before = (tmp_path / ".env").read_bytes()
    with pytest.raises(SystemExit) as ended:
        _go(tool, monkeypatch, command)
    out = capsys.readouterr().out
    assert ended.value.code == 1 and (tmp_path / ".env").read_bytes() == before, "nothing is written by itself"
    assert "Docker would not start vault: it may use 2 processor cores, and this machine has 1 processor core." in out
    assert "Write VAULT_CPUS=1 in .env. Nothing was recreated." in out
    assert set(tool.ran) <= {"config", "ps"} and tool.asked == []


@pytest.mark.parametrize("env, machine, own", [("VAULT_CPUS=1\n", 1, None), ("", 2, None), ("", None, None), ("", 1, 1),
                                               ("VAULT_CPUS=1   # the small one\n", 1, None)])
@pytest.mark.parametrize("command", EVERY)
def test_what_fits_goes_on(tmp_path, monkeypatch, command, env, machine, own):
    """With the line, with enough cores, where Docker does not say, and where a compose file of one's own gives less."""
    tool = _tool(tmp_path, monkeypatch, env, machine, own)
    with pytest.raises(Reached):
        _go(tool, monkeypatch, command)


@pytest.mark.parametrize("command", ["start", "restart", "update"])
def test_somebody_at_a_terminal_can_have_the_line_written(tmp_path, monkeypatch, capsys, command):
    tool = _tool(tmp_path, monkeypatch, yes=True)
    monkeypatch.setattr(sys, "stdin", _Terminal())
    with pytest.raises(Reached):
        _go(tool, monkeypatch, command)
    assert _cpus_of(tmp_path) == {"VAULT_CPUS": "1"} and tool.asked == ["Write VAULT_CPUS=1 in .env?"]
    # Said no: as without a terminal.
    tool = _tool(tmp_path, monkeypatch, yes=False)
    with pytest.raises(SystemExit):
        _go(tool, monkeypatch, command)
    assert _cpus_of(tmp_path) == {} and "Write VAULT_CPUS=1 in .env. Nothing" in capsys.readouterr().out


def test_no_question_where_none_is_wanted_or_an_answer_would_not_help(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", _Terminal())
    tool = _tool(tmp_path, monkeypatch, yes=True)
    with pytest.raises(SystemExit):
        _go(tool, monkeypatch, "update", "--non-interactive")
    tool = _tool(tmp_path, monkeypatch, own=3, yes=True)
    with pytest.raises(SystemExit):
        _go(tool, monkeypatch, "update")
    assert tool.asked == [] and _cpus_of(tmp_path) == {}
    assert capsys.readouterr().out.rstrip().endswith("write 1 there at most.\n  Nothing was recreated.")


TLS = "INTERNAL_TLS=%s\nREDIS_PASSWORD=cache-password-x16\n"


def _tls_tool(tmp_path, monkeypatch, on, env="", machine=1, own=None, mark=False):
    tool = _tool(tmp_path, monkeypatch, TLS % ("on" if on else "off") + env, machine, own)
    monkeypatch.setattr(tool, "_app_running", lambda: True)
    if mark:
        dv.prepare_tls_folders(str(tmp_path))
        dv.replace_file_durably(tool._switch_mark_path(), json.dumps({"previous": None}) + "\n")
    for name in ("_database_auth_report", "_ensure_internal_tls", "_drop_switch_mark", "_switch_unproven",
                 "_wait_secure_healthy"):
        monkeypatch.setattr(tool, name, lambda *a, _n=name, **k: (_ for _ in ()).throw(Reached(_n)))
    return tool


@pytest.mark.parametrize("action, on, mark", [("on", False, False), ("on", True, True), ("off", True, True),
                                              ("renew", True, False)])
@pytest.mark.parametrize("wrong", ["cores", "memory", "no number"])
def test_tls_looks_before_it_changes_anything(tmp_path, monkeypatch, capsys, action, on, mark, wrong):
    """tls recreates every container without asking the image again: Docker's refusal would come once the old ones are
    stopped."""
    tool = _tls_tool(tmp_path, monkeypatch, on, "VAULT_CPUS=two\n" if wrong == "no number" else "",
                     1 if wrong == "cores" else 4, mark=mark)
    if wrong == "memory":
        monkeypatch.setattr(tool, "_compose_services", lambda env=None: {
            "vault": {"mem_limit": "200", "memswap_limit": "100"}})
    before = {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
    with pytest.raises(SystemExit) as ended:
        tool.tls(_args("tls", action))
    assert ended.value.code == 1 and "Nothing was recreated." in capsys.readouterr().out
    assert {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()} == before
    assert set(tool.ran) <= {"config", "ps"}
    # What fits goes on.
    tool = _tls_tool(tmp_path, monkeypatch, on, machine=2, mark=mark)
    with pytest.raises(Reached):
        tool.tls(_args("tls", action))


def test_a_recreate_that_does_not_ask_the_image_again_still_looks(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, monkeypatch)
    monkeypatch.setattr(tool, "_ensure_internal_tls", lambda *a, **k: (_ for _ in ()).throw(Reached("tls")))
    with tool._before_recreate(checked=True):
        assert tool._recreate_stack(build=False) is False
    assert "Docker would not start vault" in capsys.readouterr().out and set(tool.ran) <= {"config", "ps"}
    tool = _tool(tmp_path, monkeypatch)
    assert tool._cpus_fit(services={}) is True and tool.ran == []       # Compose lists none: not asked a second time
    tool = _tool(tmp_path, monkeypatch, machine=2)
    monkeypatch.setattr(tool, "_ensure_internal_tls", lambda *a, **k: (_ for _ in ()).throw(Reached("tls")))
    with tool._before_recreate(checked=True), pytest.raises(Reached):
        tool._recreate_stack(build=False)


# ---- a backup from a larger machine ------------------------------------------------------------------------------------

def _restore_tool(tmp_path, monkeypatch, line, machine, own=None):
    """A restore of a backup whose .env has ``line``, on a host that runs a set of its own without one. Compose reads
    its environment before .env, as the real one does; ``done`` holds what the restore did, in order."""
    text = ("VAULT_VOLUME_PREFIX=dvcpus\nVAULT_DEPLOYMENT_ID=x\nVAULT_DB_PASSWORD=p\nENCRYPTION_KEY=e\nSECRET_KEY=s\n"
            "COMPOSE_PROFILES=combined\n" + line)
    bundle = tmp_path / "bundle"
    bundle.mkdir(exist_ok=True)
    (bundle / "env").write_text(text, encoding="utf-8", newline="")
    (bundle / "manifest.json").write_text(json.dumps({"volume_prefix": "dvcpus", "volumes": []}), encoding="utf-8")
    tool = _tool(tmp_path, monkeypatch, "VAULT_VOLUME_PREFIX=dvcpus\n", machine)
    done = tool.done = []

    def run_dc(*args, env=None, **_kw):
        assert args[0] == "config", args
        if not (tmp_path / ".env").exists():
            return _Proc(1, "", "no .env")
        read = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
        given = (env if env is not None and "VAULT_CPUS" in env else read).get("VAULT_CPUS")
        done.append("asked")
        return _Proc(0, json.dumps({"services": {"vault": {"cpus": own or float(given or 2)}}}))
    monkeypatch.setattr(tool, "_run_dc", run_dc)
    monkeypatch.setattr(dv, "verify_backup_coupling", lambda *a, **k: True)
    monkeypatch.setattr(dv, "container_running", lambda name, **k: False)
    monkeypatch.setattr(tool, "_recorded_archives", lambda manifest: {})
    monkeypatch.setattr(tool, "_check_bundle_archives", lambda *a, **k: {})
    monkeypatch.setattr(tool, "_stop_stack", lambda: done.append("stopped"))
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: done.append(
        ("started", dv.parse_env(Path(tool._env_path()).read_text(encoding="utf-8")).get("VAULT_CPUS"))) or True)
    return tool, argparse.Namespace(bundle_dir=str(bundle), non_interactive=True, force=True)


@pytest.mark.parametrize("line, machine, cpus", [("VAULT_CPUS=8\n", 4, "4"), ("", 1, "1"), ("VAULT_CPUS=4\n", 4, "4"),
                                                 ("", 2, None), ("VAULT_CPUS=8\n", None, "8")])
def test_a_backup_from_a_larger_machine_is_restored_with_the_cores_of_this_one(tmp_path, monkeypatch, capsys, line,
                                                                              machine, cpus):
    tool, args = _restore_tool(tmp_path, monkeypatch, line, machine)
    tool._do_restore(args)
    assert tool.done[-1] == ("started", cpus)
    said = capsys.readouterr().out
    lowered = cpus != (dv.parse_env(line).get("VAULT_CPUS"))
    assert ("the restored .env gets VAULT_CPUS=%s." % cpus in said) is lowered
    assert ("Set VAULT_CPUS=%s in .env." % cpus in said) is lowered
    # Said before anything is stopped, by the backup's figures and not by those of the .env that is here.
    assert tool.done.index("asked") < tool.done.index("stopped")


def test_a_backup_restored_where_there_is_no_env_yet_gets_the_cores_of_the_machine_too(tmp_path, monkeypatch, capsys):
    tool, args = _restore_tool(tmp_path, monkeypatch, "VAULT_CPUS=8\n", 2)
    (tmp_path / ".env").unlink()             # a new machine: Compose has nothing to say before the .env is there
    tool._do_restore(args)
    assert tool.done[-1] == ("started", "2") and "Set VAULT_CPUS=2 in .env." in capsys.readouterr().out


@pytest.mark.parametrize("line, profile", [("", "combined"), ("COMPOSE_PROFILES=\n", "combined"),
                                           ("COMPOSE_PROFILES=split\n", "split")])
def test_a_backup_without_a_profile_is_looked_at_as_one_container(tmp_path, monkeypatch, capsys, line, profile):
    """Compose takes its environment before .env, and an empty profile there leaves the vault out of its answer."""
    tool, args = _restore_tool(tmp_path, monkeypatch, "", 4)
    backup = tmp_path / "bundle" / "env"
    backup.write_text(backup.read_text(encoding="utf-8").replace("COMPOSE_PROFILES=combined\n", line),
                      encoding="utf-8", newline="")
    monkeypatch.delenv("COMPOSE_PROFILES", raising=False)
    asked = []

    def run_dc(*_args, env=None, **_kw):
        asked.append((env or {}).get("COMPOSE_PROFILES"))
        name = {"combined": "vault", "split": "vault-api"}.get(asked[-1], "vault-db")
        limits = {} if name == "vault-db" else {"mem_limit": "200", "memswap_limit": "100"}
        return _Proc(0, json.dumps({"services": {name: limits}}))
    monkeypatch.setattr(tool, "_run_dc", run_dc)
    with pytest.raises(SystemExit):
        tool._do_restore(args)
    assert asked == [profile] and "stopped" not in tool.done
    assert "The backup was not restored and nothing was stopped." in capsys.readouterr().out


def test_a_backup_this_hosts_own_compose_file_keeps_from_starting_stops_nothing(tmp_path, monkeypatch, capsys):
    tool, args = _restore_tool(tmp_path, monkeypatch, "", 1, own=3)
    before = (tmp_path / ".env").read_bytes()
    with pytest.raises(SystemExit):
        tool._do_restore(args)
    assert "stopped" not in tool.done and (tmp_path / ".env").read_bytes() == before
    out = capsys.readouterr().out
    assert "write 1 there at most" in out and "The backup was not restored and nothing was stopped." in out
    tool, args = _restore_tool(tmp_path, monkeypatch, "", 4)
    monkeypatch.setattr(tool, "_compose_services", lambda env=None: {
        "vault": {"mem_limit": "200", "memswap_limit": "100"}})
    with pytest.raises(SystemExit):
        tool._do_restore(args)
    assert "stopped" not in tool.done
    assert "The backup was not restored and nothing was stopped." in capsys.readouterr().out


@pytest.mark.parametrize("command", EVERY)
def test_a_line_that_is_no_number_stops_it_too(tmp_path, monkeypatch, capsys, command):
    tool = _tool(tmp_path, monkeypatch, "VAULT_CPUS=two\n")
    try:
        assert _go(tool, monkeypatch, command) is False
    except SystemExit as ended:
        assert ended.code == 1
    out = capsys.readouterr().out
    assert out.count("VAULT_CPUS=two is not a number of processor cores") == 1 and tool.ran == []


@pytest.mark.parametrize("machine, answer, cpus, said", [
    (1, "2", {"VAULT_CPUS": "1"}, ONE), (1, "7", {"VAULT_CPUS": "1"}, ONE), (1, "6", {"VAULT_CPUS": "1"}, ONE),
    (4, "5", {"VAULT_CPUS": "4"}, None), (8, "2", {}, None), (None, "2", {}, None),
    (2, "5", {}, "That size was measured with 4 processor cores, and this machine has 2: at busy times people wait "
                 "longer.")])
def test_memory_writes_the_cores_as_well(tmp_path, monkeypatch, capsys, machine, answer, cpus, said):
    tool = _tool(tmp_path, monkeypatch, machine=machine, answers=[answer])
    monkeypatch.setattr(tool, "_recreate_stack", lambda build: True)
    tool.memory(_args("memory"))
    out = capsys.readouterr().out
    assert _cpus_of(tmp_path) == cpus
    assert said in out if said else ("This machine has" not in out and "measured with" not in out)


@pytest.mark.parametrize("answer", ["6", "7"])
def test_figures_of_ones_own_and_a_vault_left_as_it_is_keep_their_cores(tmp_path, monkeypatch, answer):
    tool = _tool(tmp_path, monkeypatch, "VAULT_CPUS=4\n", machine=8, answers=[answer])
    monkeypatch.setattr(tool, "_recreate_stack", lambda build: True)
    tool.memory(_args("memory"))
    assert _cpus_of(tmp_path) == {"VAULT_CPUS": "4"}


def test_memory_takes_the_cores_without_a_question(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, monkeypatch, "VAULT_CPUS=4\n", machine=8)
    monkeypatch.setattr(tool, "_recreate_stack", lambda build: True)
    tool.memory(_args("memory", "--non-interactive", "--memory", "700m"))
    assert _cpus_of(tmp_path) == {"VAULT_CPUS": "4"}, "a figure of one's own stays"
    tool.memory(_args("memory", "--non-interactive", "--cpus", "3"))
    assert _cpus_of(tmp_path) == {"VAULT_CPUS": "3"}
    tool.memory(_args("memory", "--non-interactive", "--for", "hundred", "--cpus", "6"))
    assert _cpus_of(tmp_path) == {"VAULT_CPUS": "6"}
    tool.memory(_args("memory", "--non-interactive", "--for", "team"))
    assert _cpus_of(tmp_path) == {"VAULT_CPUS": ""}
    for flag, said in (("9", "VAULT_CPUS=9 is more than this machine has (8 processor cores)"), ("0", "not a number")):
        with pytest.raises(SystemExit):
            tool.memory(_args("memory", "--non-interactive", "--cpus", flag))
        got = capsys.readouterr()
        assert said in got.out + got.err and _cpus_of(tmp_path) == {"VAULT_CPUS": ""}


def test_memory_that_only_shows_says_that_the_machine_has_less(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, monkeypatch)
    tool.memory(_args("memory", "--non-interactive"))
    out = capsys.readouterr().out
    assert "at most 2  (as shipped)" in out and "VAULT_CPUS=2.0 is more than this machine has (1 processor core)" in out
    assert _cpus_of(tmp_path) == {} and tool.ran == []


def test_setup_writes_what_the_machine_has(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(dv, "docker_engine_kind", lambda *a, **k: "plain")
    monkeypatch.setattr(dv, "generate_self_signed_cert", lambda *a, **k: (True, "certificate"))
    monkeypatch.setattr(dv, "apply_cert_owner", lambda *a, **k: (True, ""))
    flags = ("setup", "--no-start", "--non-interactive", "--server-name", "vault.example.com")
    for machine, more, cpus in ((1, (), {"VAULT_CPUS": "1"}), (2, (), {}), (8, ("--for", "hundred"),
                                                                           {"VAULT_CPUS": "4"})):
        tool = _tool(tmp_path, monkeypatch, None, machine)
        tool.setup(_args(*flags, *more))
        assert _cpus_of(tmp_path) == cpus, machine
        assert (ONE in capsys.readouterr().out) is (machine == 1)
        os.remove(tmp_path / ".env")
    # And over a .env that is there, moved to a smaller machine; the other lines stay as they are.
    tool = _tool(tmp_path, monkeypatch, None, 4)
    tool.setup(_args(*flags, "--for", "hundred"))
    before = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    monkeypatch.setattr(dv, "machine_cpus", lambda run=None: 1)
    tool.setup(_args(*flags))
    after = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert before["VAULT_CPUS"] == "4" and dict(before, VAULT_CPUS="1") == {k: after[k] for k in before}


def test_the_lines_go_with_the_deployment_to_a_fresh_set():
    env = {"ENCRYPTION_KEY": "k", "SERVER_NAME": "vault.example.com", "VAULT_CPUS": "1", "VAULT_SFTP_CPUS": "1.0"}
    lines = dv.build_env_lines(dv.new_set_config(env, "dv_new", "ab12cd34"))
    assert "VAULT_CPUS=1" in lines and not [line for line in lines if line.startswith("VAULT_SFTP_CPUS")]


@pytest.mark.docker
@pytest.mark.parametrize("text, cpus", [("", {"vault": 2, "vault-api": 2, "vault-sftp": 1}),
                                        ("VAULT_CPUS=\n", {"vault": 2}),
                                        ("VAULT_CPUS=1.5\nVAULT_SFTP_CPUS=0.5\n",
                                         {"vault": 1.5, "vault-api": 1.5, "vault-sftp": 0.5})])
def test_compose_gives_each_container_its_line(tmp_path, text, cpus):
    if shutil.which("docker") is None or subprocess.run(["docker", "compose", "version"],
                                                        capture_output=True).returncode != 0:
        pytest.skip("docker compose is not here")
    shutil.copytree(ROOT / "deploy", tmp_path / "deploy")
    (tmp_path / ".env").write_text("VAULT_DB_PASSWORD=renderonly\n" + text, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k not in DEFAULTS and not k.startswith("COMPOSE_")}
    r = subprocess.run(["docker", "compose", "--env-file", ".env", "-f", "deploy/docker-compose.secure.yml",
                        "--profile", "combined", "--profile", "split", "config", "--format", "json"],
                       cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=90)
    assert r.returncode == 0, r.stderr[:800]
    services = json.loads(r.stdout)["services"]
    assert {name: services[name]["cpus"] for name in cpus} == cpus
    assert dv.cpus_beyond_machine(services, 1, {"VAULT_CPUS": "1.5"} if "1.5" in text else {})[1] == {"VAULT_CPUS": "1"}
