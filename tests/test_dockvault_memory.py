"""How much memory a vault may use is a line in .env (VAULT_MEMORY and three more): what setup and `dockvault.py
memory` ask and write, what they refuse, and the look at an operator's own compose file before anything is stopped.
Offline: Docker is a stand-in, except in the tests marked docker, which render the compose files."""
import importlib.util
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("dockvault_memory_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

COMPOSE = {"docker-compose.yml": {"vault-db", "vault-redis", "vault-api", "vault-sftp"},
           "docker-compose.secure.yml": {"vault-db", "vault-redis", "vault", "vault-api", "vault-sftp"}}
LINE_OF = {"vault-db": "VAULT_DB_MEMORY", "vault-redis": "VAULT_CACHE_MEMORY", "vault": "VAULT_MEMORY",
           "vault-api": "VAULT_MEMORY", "vault-sftp": "VAULT_SFTP_MEMORY"}
DEFAULTS = {name: default for _key, name, default in dv.MEMORY_ENV_KEYS}
GIB = 1024


class _Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


@pytest.fixture(autouse=True)
def _nothing_of_this_host(monkeypatch):
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)
    monkeypatch.setattr(dv, "machine_cpus", lambda run=None: None)       # test_dockvault_cpus.py says how many
    for name in DEFAULTS:
        monkeypatch.delenv(name, raising=False)


# ---- the compose files, .env.example and the documents -------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(COMPOSE))
def test_each_container_takes_its_memory_from_env_and_todays_figure_without_a_line(name):
    services = yaml.safe_load((ROOT / "deploy" / name).read_text(encoding="utf-8"))["services"]
    assert set(services) == COMPOSE[name]
    for service, body in services.items():
        line = LINE_OF[service]
        assert body["mem_limit"] == "${%s:-%s}" % (line, DEFAULTS[line]), service
        assert body.get("memswap_limit") == (None if service == "vault-db" else body["mem_limit"]), service
    assert DEFAULTS == {"VAULT_MEMORY": "4g", "VAULT_SFTP_MEMORY": "2g", "VAULT_DB_MEMORY": "1g",
                        "VAULT_CACHE_MEMORY": "512m"}


def test_the_example_file_shows_each_line_at_the_compose_default():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    for name, default in DEFAULTS.items():
        assert re.search("^# %s=%s$" % (name, default), text, re.M), name
    said = " ".join(text.replace("\n#", " ").split())
    assert ("at least %dm, or %dm with SFTP in the same container; the database %dm and the cache %dm" % (
        dv.VAULT_NEEDS_MIB[False], dv.VAULT_NEEDS_MIB[True], dv.DATABASE_NEEDS_MIB, dv.CACHE_NEEDS_MIB)) in said


def test_the_sizes_are_the_ones_the_readme_gives():
    table = (ROOT / "README.md").read_text(encoding="utf-8").split("## How much memory", 1)[1].split("\n## ", 1)[0]
    rows = [[cell.strip() for cell in line.strip("|\n").split("|")] for line in table.splitlines()
            if line.startswith("| ")][2:2 + len(dv.VAULT_SIZES)]
    for (name, _words, vault, _db, _cache, server), row in zip(dv.VAULT_SIZES, rows):
        together = dv.memory_words(dv.memory_together(dv.memory_for(name)))
        assert [row[1].split(",")[0], row[2], row[3]] == [dv.memory_words(vault), together, "%d GB" % server], name
    for words in ("VAULT_MEMORY=512m", "VAULT_DB_MEMORY", "VAULT_CACHE_MEMORY", "dockvault.py memory"):
        assert words in table, words
    assert "mem_limit" not in table


def test_what_the_vault_needs_is_what_the_vault_counts(monkeypatch):
    from app.core import admin_on_demand, hash_slots
    from app.core.sftp_versions import COMBINED_SFTP_ENV
    for sftp, least in dv.VAULT_NEEDS_MIB.items():
        monkeypatch.setenv(COMBINED_SFTP_ENV, "on" if sftp else "off")
        assert least == -(-hash_slots.least_to_sign_in() // dv.MIB), sftp
    assert dv.ADMIN_ON_DEMAND_MIB * dv.MIB == admin_on_demand.AT_REST_BYTES


# ---- a figure ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, mib", [("512m", 512), ("1g", 1024), ("1.5G", 1536), ("512MB", 512), ("2GiB", 2048),
                                       ("512 m", 512), ("512", None), ("1t", None), ("g", None), ("-1g", None),
                                       ("1g ", None), ("", None), ("half", None), ("1,5g", None)])
def test_a_figure_has_a_unit(text, mib):
    assert dv.memory_mib(text) == mib


@pytest.mark.parametrize("name, value, sftp, said", [
    ("VAULT_MEMORY", "512", False, "VAULT_MEMORY=512 is not a size: write a number with m or g, for example 512m or 1g"),
    ("VAULT_MEMORY", "283m", False, "VAULT_MEMORY=283m is too little: the vault needs at least 284m"),
    ("VAULT_MEMORY", "284m", False, None),
    ("VAULT_MEMORY", "397m", True,
     "VAULT_MEMORY=397m is too little: the vault needs at least 398m with SFTP in the same container"),
    ("VAULT_MEMORY", "398m", True, None),
    ("VAULT_SFTP_MEMORY", "283m", True, "VAULT_SFTP_MEMORY=283m is too little: the SFTP server needs at least 284m"),
    ("VAULT_SFTP_MEMORY", "284m", True, None),
    ("VAULT_DB_MEMORY", "127m", True, "VAULT_DB_MEMORY=127m is too little: the database needs at least 128m"),
    ("VAULT_DB_MEMORY", "128m", True, None),
    ("VAULT_CACHE_MEMORY", "23m", True, "VAULT_CACHE_MEMORY=23m is too little: the cache needs at least 24m"),
    ("VAULT_CACHE_MEMORY", "24m", True, None),
    ("VAULT_MEMORY", None, True, "VAULT_MEMORY has a quote that is never closed, so docker compose cannot read .env"),
])
def test_a_wrong_figure_is_refused_with_the_right_one(name, value, sftp, said):
    assert dv.memory_problem(name, value, sftp) == said
    assert dv.memory_problems({name: value}, sftp) == ([said] if said else [])
    assert dv.memory_problems({name: ""}, sftp) == [], "an empty line is the default"


def test_every_size_offered_is_one_that_is_taken():
    for name, *_rest in dv.VAULT_SIZES:
        for sftp, split, on_demand in [(a, b, c) for a in (False, True) for b in (False, True) for c in (False, True)]:
            lines = dv.memory_for(name, sftp or split, split, on_demand)
            assert dv.memory_problems(lines, sftp and not split) == [], (name, lines)
            assert ("VAULT_SFTP_MEMORY" in lines) is split


def test_what_else_runs_in_the_container_counts():
    assert dv.memory_for("family") == {"VAULT_MEMORY": "400m", "VAULT_DB_MEMORY": "128m", "VAULT_CACHE_MEMORY": "24m"}
    assert dv.memory_for("family", sftp=True) == dv.memory_for("team")
    assert dv.memory_for("team", on_demand=True)["VAULT_MEMORY"] == "656m"
    assert dv.memory_for("hundred")["VAULT_MEMORY"] == "1g"
    assert dv.memory_for("office", True, True)["VAULT_SFTP_MEMORY"] == "512m"
    assert dv.memory_together({}) == 5.5 * GIB and dv.memory_together({}, split=True) == 7.5 * GIB


@pytest.mark.parametrize("machine, kind, name", [
    (None, {}, "as-shipped"), (400, {}, "family"), (960, {}, "team"), (1960, {}, "busy-office"),
    (1960, {"sftp": True, "split": True}, "office"), (3900, {}, "hundred"), (7900, {}, "as-shipped")])
def test_the_suggestion_is_the_largest_size_the_machine_has_room_for(machine, kind, name):
    assert dv.memory_suggestion(machine, **kind) == name


def test_the_machines_memory_is_what_docker_says():
    assert dv.machine_memory_mib(lambda cmd, **k: _Proc(0, "%d\n" % (2 * GIB * dv.MIB))) == 2 * GIB
    assert dv.machine_memory_mib(lambda cmd, **k: _Proc(1, "123")) is None
    assert dv.machine_memory_mib(lambda cmd, **k: _Proc(0, "<no value>")) is None

    def none(*_a, **_k):
        raise OSError("no docker")
    assert dv.machine_memory_mib(none) is None


# ---- the question --------------------------------------------------------------------------------------------------

def _tool(tmp_path, monkeypatch, env="", machine=2 * GIB, answers=(), yes=True):
    """A tool over ``env`` on a machine with ``machine`` MiB; ``answers`` go to the questions one by one (after them,
    Enter), and every yes-or-no question is answered with ``yes`` (None: its default)."""
    if env is not None:
        (tmp_path / ".env").write_text("COMPOSE_PROFILES=combined\n" + env, encoding="utf-8", newline="")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    left, asked, recreated = list(answers), [], []
    monkeypatch.setattr(dv, "machine_memory_mib", lambda run=None: machine)

    def ask(prompt, pal, default=None):
        asked.append((prompt, default))
        return left.pop(0) if left else (default or "")

    def confirm(prompt, pal, default=True):
        asked.append((prompt, default))
        return default if yes is None else yes
    monkeypatch.setattr(dv, "ask", ask)
    monkeypatch.setattr(dv, "confirm", confirm)
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(tool, "_beside_another", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_refuse_beside_another", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_say_beside_another", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_recreate_stack", lambda build: recreated.append(build) or True)
    tool.asked, tool.recreated = asked, recreated
    return tool


def _memory_of(tmp_path):
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    return {name: env[name] for name in DEFAULTS if name in env}


def _args(*argv):
    return dv.build_parser().parse_args(list(argv))


def _asked(tool, *shape):
    """The memory lines the question ends with (test_dockvault_cpus.py has the processor cores)."""
    return {name: value for name, value in tool._ask_who_for(*shape).items() if name in DEFAULTS}


@pytest.mark.parametrize("answer, who", [("1", "family"), ("2", "team"), ("3", "office"), ("4", "busy-office"),
                                         ("5", "hundred")])
def test_the_answer_writes_that_rows_lines(tmp_path, monkeypatch, capsys, answer, who):
    tool = _tool(tmp_path, monkeypatch, machine=16 * GIB, answers=[answer])
    tool.memory(_args("memory"))
    assert _memory_of(tmp_path) == dv.memory_for(who)
    out = capsys.readouterr().out
    for size in dv.VAULT_SIZES:
        assert size[1] in out
    assert tool.recreated == [False], "recreated once, never built"


def test_a_vault_that_is_there_keeps_its_figures_on_enter(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, monkeypatch, "VAULT_MEMORY=768m\n")
    before = (tmp_path / ".env").read_bytes()
    tool.memory(_args("memory"))
    out = capsys.readouterr().out
    assert (tmp_path / ".env").read_bytes() == before and tool.recreated == []
    assert "at most 768m  (VAULT_MEMORY in .env)" in out and "at most 1g  (as shipped)" in out
    assert "Leave it as it is (768 MiB)" in out and "Left unchanged." in out


def test_a_new_vault_is_offered_what_the_machine_has_room_for(tmp_path, monkeypatch):
    for machine, wanted in ((960, dv.memory_for("team")), (3900, dv.memory_for("hundred")), (16 * GIB, {}), (None, {})):
        tool = _tool(tmp_path, monkeypatch, machine=machine)
        assert _asked(tool, False, False, False) == wanted, machine


def test_a_choice_beyond_the_machine_is_said_with_both_figures_and_can_be_taken(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, monkeypatch, machine=960, answers=["5"])
    assert _asked(tool, True, False, False) == dv.memory_for("hundred")
    said = ("The vault, its database and its cache may then take 2 GiB together, and this machine has 960 MiB: when "
            "they need it all, the system ends one of them.")
    assert capsys.readouterr().out.count(said) == 1
    # Not taken, the question comes again.
    tool = _tool(tmp_path, monkeypatch, machine=960, answers=["5", "2"], yes=False)
    assert _asked(tool, True, False, False) == dv.memory_for("team")
    # Nobody there to answer: the suggestion, on a machine too small for any size as well.
    tool = _tool(tmp_path, monkeypatch, machine=300, yes=None)
    assert _asked(tool, True, False, False) == dv.memory_for("team")


def test_figures_of_ones_own_are_asked_until_they_are_enough(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, monkeypatch, "RUN_SFTP=1\n", machine=16 * GIB,
                 answers=["9", "6", "600", "300m", "600m", "256m", "64m"])
    tool.memory(_args("memory"))
    assert _memory_of(tmp_path) == {"VAULT_MEMORY": "600m", "VAULT_DB_MEMORY": "256m", "VAULT_CACHE_MEMORY": "64m"}
    out = capsys.readouterr().out
    assert "choose a number from 1 to 7" in out and "VAULT_MEMORY=600 is not a size" in out
    assert "VAULT_MEMORY=300m is too little: the vault needs at least 398m" in out
    assert not [p for p, _d in tool.asked if p.startswith("The SFTP server")]


# ---- without questions ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("env, flags, wanted", [
    ("", ["--for", "office"], dv.memory_for("office")),
    ("RUN_SFTP=1\n", ["--for", "family"], dv.memory_for("team")),
    ("ADMIN_SURFACE=on_demand\n", ["--for", "team"], dv.memory_for("team", on_demand=True)),
    ("", ["--memory", "700m"], {"VAULT_MEMORY": "700m"}),
    ("", ["--for", "office", "--memory", "700m", "--database-memory", "256m", "--cache-memory", "48m"],
     {"VAULT_MEMORY": "700m", "VAULT_DB_MEMORY": "256m", "VAULT_CACHE_MEMORY": "48m"}),
    ("VAULT_MEMORY=700m\nVAULT_DB_MEMORY=256m\n", ["--for", "as-shipped"], {"VAULT_MEMORY": "", "VAULT_DB_MEMORY": ""}),
])
def test_flags_set_it_without_a_question(tmp_path, monkeypatch, env, flags, wanted):
    tool = _tool(tmp_path, monkeypatch, env)
    tool.memory(_args("memory", "--non-interactive", *flags))
    assert _memory_of(tmp_path) == wanted and tool.asked == [] and tool.recreated == [False]


def test_the_split_layout_gives_the_sftp_server_its_own(tmp_path, monkeypatch):
    tool = _tool(tmp_path, monkeypatch, "COMPOSE_PROFILES=split\n")
    tool.memory(_args("memory", "--non-interactive", "--for", "team", "--sftp-memory", "300m"))
    assert _memory_of(tmp_path) == dict(dv.memory_for("team"), VAULT_SFTP_MEMORY="300m")


@pytest.mark.parametrize("flags, said", [
    (["--memory", "300m"], "VAULT_MEMORY=300m is too little: the vault needs at least 398m"),
    (["--memory", "512"], "VAULT_MEMORY=512 is not a size: write a number with m or g, for example 512m or 1g"),
    (["--memory", ""], "is not a size"),
    (["--for", "team", "--database-memory", "10m"], "the database needs at least 128m")])
def test_a_wrong_flag_changes_nothing(tmp_path, monkeypatch, capsys, flags, said):
    tool = _tool(tmp_path, monkeypatch, "RUN_SFTP=1\n")
    before = (tmp_path / ".env").read_bytes()
    with pytest.raises(SystemExit):
        tool.memory(_args("memory", "--non-interactive", *flags))
    out = capsys.readouterr()
    assert said in out.out + out.err and "Nothing was changed" in out.out + out.err
    assert (tmp_path / ".env").read_bytes() == before and tool.recreated == []


def test_show_only_and_no_restart(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, monkeypatch)
    tool.memory(_args("memory", "--non-interactive"))
    assert _memory_of(tmp_path) == {} and tool.recreated == [] and "Left unchanged." in capsys.readouterr().out
    tool.memory(_args("memory", "--for", "team", "--no-restart"))
    assert _memory_of(tmp_path) == dv.memory_for("team") and tool.recreated == []
    assert "Not restarting" in capsys.readouterr().out


def test_a_stack_that_does_not_come_up_is_said(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, monkeypatch)
    monkeypatch.setattr(tool, "_recreate_stack", lambda build: False)
    with pytest.raises(SystemExit):
        tool.memory(_args("memory", "--non-interactive", "--for", "team"))
    assert "Applied." not in capsys.readouterr().out


def test_memory_is_in_the_menu_and_shows_a_line_it_cannot_read(tmp_path, monkeypatch, capsys):
    label = dict(dv.MENU)["memory"]
    assert all(ord(ch) < 128 for ch in label)
    tool = _tool(tmp_path, monkeypatch, "VAULT_MEMORY=lots\n")
    assert tool.handler("memory") == tool.memory
    tool.memory(_args("memory", "--non-interactive"))
    assert "VAULT_MEMORY=lots is not a size" in capsys.readouterr().out
    tool.memory(_args("memory"))                                   # and the question still comes
    assert "Leave it as it is" in capsys.readouterr().out


# ---- setup ---------------------------------------------------------------------------------------------------------

def _setup_env(tmp_path, monkeypatch, *flags, **kind):
    tool = _tool(tmp_path, monkeypatch, None, **kind)
    monkeypatch.setattr(dv, "docker_engine_kind", lambda *a, **k: "plain")
    monkeypatch.setattr(dv, "generate_self_signed_cert", lambda *a, **k: (True, "certificate"))
    monkeypatch.setattr(dv, "apply_cert_owner", lambda *a, **k: (True, ""))
    tool.setup(_args("setup", "--no-start", "--non-interactive", "--server-name", "vault.example.com", *flags))
    return _memory_of(tmp_path)


def test_setup_writes_the_lines_a_flag_asks_for_and_none_without_one(tmp_path, monkeypatch):
    assert _setup_env(tmp_path, monkeypatch) == {}
    os.remove(tmp_path / ".env")
    assert _setup_env(tmp_path, monkeypatch, "--for", "family", "--enable-sftp") == dv.memory_for("team")
    # Over a .env that is there, the flags apply too, and the rest of it stays.
    before = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert _setup_env(tmp_path, monkeypatch, "--memory", "800m") == dict(dv.memory_for("team"), VAULT_MEMORY="800m")
    after = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert {k: v for k, v in after.items() if k not in DEFAULTS and k in before} == {
        k: v for k, v in before.items() if k not in DEFAULTS}


def test_setup_asks_whom_the_vault_is_for(tmp_path, monkeypatch, capsys):
    """At a terminal with every answer left at its default: the size this machine has room for."""
    tool = _tool(tmp_path, monkeypatch, None, machine=960, yes=None, answers=["vault.example.com"])
    monkeypatch.setattr(dv, "docker_engine_kind", lambda *a, **k: "plain")
    monkeypatch.setattr(dv, "prompt_free_port", lambda pal, label, default, **k: default)
    monkeypatch.setattr(dv, "ask_secret", lambda *a, **k: "")
    monkeypatch.setattr(dv, "fetch_release_tags", lambda *a, **k: [])
    cfg = tool._collect_setup_config(_args("setup"))
    lines = dict(line.split("=", 1) for line in dv.build_env_lines(cfg) if "=" in line and not line.startswith("#"))
    assert {k: lines[k] for k in DEFAULTS if k in lines} == dv.memory_for("team")
    assert capsys.readouterr().out.count("Who is this vault for?") == 1


def test_the_lines_go_with_the_deployment_to_a_fresh_set():
    env = dict(dv.memory_for("office"), ENCRYPTION_KEY="k", SERVER_NAME="vault.example.com")
    lines = dv.build_env_lines(dv.new_set_config(env, "dv_new", "ab12cd34"))
    for name, value in dv.memory_for("office").items():
        assert "%s=%s" % (name, value) in lines
    assert not [line for line in dv.build_env_lines(dv.new_set_config(dict(env, VAULT_MEMORY="4g"), "x", "ab12cd34"))
                if line.startswith("VAULT_MEMORY")], "today's figure is written nowhere"


# ---- before anything is stopped ------------------------------------------------------------------------------------

@pytest.mark.parametrize("line, said", [("VAULT_MEMORY=512", "is not a size"), ("VAULT_MEMORY=300m", "at least 398m"),
                                        ("VAULT_MEMORY=600m", None), ("VAULT_MEMORY=600m   # the office", None)])
@pytest.mark.parametrize("command", ["_recreate_stack", "_start_secure_stack", "restart", "update"])
def test_a_wrong_line_stops_every_start_before_docker_is_asked(tmp_path, monkeypatch, capsys, line, said, command):
    # With a release image, which a start would pull before anything else.
    tool = _tool(tmp_path, monkeypatch, "RUN_SFTP=1\nDOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.41.0\n" + line + "\n")
    monkeypatch.setattr(tool, "_recreate_stack", type(tool)._recreate_stack.__get__(tool))
    monkeypatch.setattr(tool, "_refuse_incomplete_restore", lambda *a, **k: None)

    class Reached(Exception):
        pass

    def run_dc(*args, **kw):
        raise Reached(args)
    monkeypatch.setattr(tool, "_run_dc", run_dc)
    for name in ("_note_a_misspelt_no_addresses", "_normalize_compose_profile", "_ensure_release_image",
                 "_refuse_a_taken_admin_port", "_compose_services"):
        monkeypatch.setattr(tool, name, lambda *a, **k: (_ for _ in ()).throw(Reached(name)))
    run = {"_recreate_stack": lambda: tool._recreate_stack(build=False), "_start_secure_stack": tool._start_secure_stack,
           "restart": lambda: tool.restart(_args("restart")), "update": lambda: tool.update(_args("update"))}[command]
    if said is None:
        with pytest.raises(Reached):
            run()
        return
    try:
        assert run() is False
    except SystemExit as exc:
        assert exc.code
    out = capsys.readouterr().out
    assert said in out and "Nothing was recreated." in out


OWN = """# more for us
services:
  vault-db:
    mem_limit: 3g
  vault:   # the web server
    environment:
      A: b
    mem_limit: "8g"
"""


def _files(tmp_path, own=OWN):
    shutil.copytree(ROOT / "deploy", tmp_path / "deploy")
    (tmp_path / "own.yml").write_text(own, encoding="utf-8")
    (tmp_path / "docker-compose.secure.yml").write_text(
        "name: x\ninclude:\n  - path:\n      - deploy/docker-compose.secure.yml\n      - own.yml   # ours\n",
        encoding="utf-8")
    return [str(tmp_path / "docker-compose.secure.yml")]


def _services(**limits):
    return {name.replace("_", "-"): {"mem_limit": str(m * dv.MIB), **({"memswap_limit": str(s * dv.MIB)} if s else {})}
            for name, (m, s) in limits.items()}


def test_a_compose_file_that_raises_only_the_memory_is_named_with_both_lines(tmp_path):
    files = _files(tmp_path)
    said = dv.memory_above_swap(_services(vault=(8192, 4096), vault_db=(3072, None), vault_redis=(512, 512)), files,
                                str(tmp_path))
    at = [i for i, line in enumerate((tmp_path / "deploy/docker-compose.secure.yml").read_text(
        encoding="utf-8").splitlines(), 1) if "memswap_limit: *vault-memory" in line]
    assert said == [
        "Docker would not start vault: its memory (mem_limit, 8 GiB) is above its memory and swap together "
        "(memswap_limit, 4 GiB).",
        '  own.yml, line 8: mem_limit: "8g"',
        "  deploy/docker-compose.secure.yml, line %d: memswap_limit: *vault-memory" % at[0],
        "  Take the first line out and write VAULT_MEMORY=8192m in .env."]


@pytest.mark.parametrize("memory, swap", [(4096, 4096), (4096, 8192), (4096, None), (8192, 0)])
def test_what_docker_starts_is_not_refused(tmp_path, memory, swap):
    assert dv.memory_above_swap(_services(vault=(memory, swap)), _files(tmp_path), str(tmp_path)) == []


def test_unlimited_swap_and_odd_answers_are_not_refused():
    assert dv.memory_above_swap({"vault": {"mem_limit": "100", "memswap_limit": "-1"}, "a": None,
                                 "b": {"mem_limit": "x", "memswap_limit": "1"}}, []) == []


def _update_over(tmp_path, monkeypatch, services):
    tool = _tool(tmp_path, monkeypatch, "DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.41.0\n")
    files = _files(tmp_path)
    ran = []

    def run_dc(*args, **kw):
        ran.append(args)
        return _Proc(0, json.dumps({"services": services}) if args[:1] == ("config",) else "vault\n"
                     if args[:1] == ("ps",) else "")
    monkeypatch.setattr(tool, "_run_dc", run_dc)
    monkeypatch.setattr(tool, "_refuse_incomplete_restore", lambda *a, **k: None)
    assert files
    return tool, ran


@pytest.mark.parametrize("command", ["update", "recreate"])
def test_update_and_every_start_look_before_anything_is_stopped(tmp_path, monkeypatch, capsys, command):
    tool, ran = _update_over(tmp_path, monkeypatch, _services(vault=(8192, 4096)))
    before = (tmp_path / ".env").read_bytes()
    with pytest.raises(dv.StartRefused):
        if command == "update":
            tool.update(_args("update", "--tag", "v0.42.0", "--yes", "--non-interactive"))
        else:
            type(tool)._recreate_stack(tool, build=False)
    out = capsys.readouterr().out
    assert "own.yml, line 8" in out and "the deployment keeps running as it is" in out
    assert {args[0] for args in ran} <= {"config", "ps"}, ran
    assert (tmp_path / ".env").read_bytes() == before


# ---- what docker compose itself makes of it ------------------------------------------------------------------------

def _render(tmp_path, env_text, own=None):
    if shutil.which("docker") is None or subprocess.run(["docker", "compose", "version"],
                                                        capture_output=True).returncode != 0:
        pytest.skip("docker compose is not here")
    files = _files(tmp_path, own or "services: {}\n")
    (tmp_path / ".env").write_text("VAULT_DB_PASSWORD=renderonly\n" + env_text, encoding="utf-8")
    run_env = {k: v for k, v in os.environ.items() if k not in DEFAULTS and not k.startswith("COMPOSE_")}
    r = subprocess.run(["docker", "compose", "-f", files[0], "--profile", "combined", "--profile", "split", "config",
                        "--format", "json"], cwd=str(tmp_path), env=run_env, capture_output=True, text=True, timeout=90)
    assert r.returncode == 0, r.stderr[:800]
    return json.loads(r.stdout)["services"], files


@pytest.mark.docker
@pytest.mark.parametrize("env_text, wanted", [
    ("", {"vault": 4096, "vault-api": 4096, "vault-sftp": 2048, "vault-db": 1024, "vault-redis": 512}),
    ("VAULT_MEMORY=\n", {"vault": 4096}),
    ("VAULT_MEMORY=600m\nVAULT_SFTP_MEMORY=1.5g\nVAULT_DB_MEMORY=192m\nVAULT_CACHE_MEMORY=24MiB\n",
     {"vault": 600, "vault-api": 600, "vault-sftp": 1536, "vault-db": 192, "vault-redis": 24})])
def test_compose_gives_each_container_its_line(tmp_path, env_text, wanted):
    services, files = _render(tmp_path, env_text)
    for name, mib in wanted.items():
        assert int(services[name]["mem_limit"]) == mib * dv.MIB, name
        assert services[name].get("memswap_limit") == (None if name == "vault-db" else services[name]["mem_limit"])
    assert dv.memory_above_swap(services, files, str(tmp_path)) == []


@pytest.mark.docker
def test_compose_renders_an_own_file_as_the_look_reads_it(tmp_path):
    services, files = _render(tmp_path, "", OWN)
    said = dv.memory_above_swap(services, files, str(tmp_path))
    assert '  own.yml, line 8: mem_limit: "8g"' in said and len(said) == 4
