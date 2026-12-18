"""The host tool reads the web container's version and its storage volume's size with the image's own Python.

dockvault.py asks the running web container two things by `docker exec`: the version in /app/VERSION and the size
of the storage volume. Both used to run a shell tool there (`cat`, `df`). Each now runs the image's Python with its
code given inline, so the image needs no shell tool for them, and a running image older than the tool (the usual
case before an update) answers as a new one does: no module has to be in it.

What must hold: neither read runs a shell tool; every exec into the web container, anywhere in the tool, runs
python; the volume's counts are the ones `df -kP` printed, from the same numbers; and the reads keep their way out
when nothing answers (the second container name, then "unknown").
"""
from __future__ import annotations

import argparse
import ast
import importlib.util
import os
import runpy
import sys
import types
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("dockvault_container_reads", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

SHELL_TOOLS = frozenset({"cat", "df", "sh", "ash", "bash", "busybox", "ls", "stat", "head", "tail"})


def _old_df_parser(stdout):
    """How the tool read `df -kP /app/storage` before, as it was: the 1024-blocks, Used and Available columns of
    the last line, in bytes, as (used, available, total)."""
    lines = [ln for ln in (stdout or "").splitlines() if ln.strip()]
    if len(lines) < 2:
        return None
    parts = lines[-1].split()
    if len(parts) < 4:
        return None
    try:  # df -kP columns: Filesystem 1024-blocks Used Available Capacity Mounted
        total, used, avail = (int(parts[1]) * 1024, int(parts[2]) * 1024, int(parts[3]) * 1024)
    except ValueError:
        return None
    return (used, avail, total)


# Recorded on 2026-12-09, each in a throwaway container of its image, with os.statvfs read before and after
# `df -kP <path>` and the same both times: the image the vault built on then (python:3.14-alpine; it now pins
# python:3.14-alpine3.24, whose BusyBox df prints the same), and the vault's own image of 0.33.0 (an older image
# than this tool, which the reads must still be answered by).
_HEADER = "Filesystem           1024-blocks    Used Available Capacity Mounted on\n"
RECORDED = [
    pytest.param("/", dict(f_bsize=4096, f_frsize=4096, f_blocks=263940717, f_bfree=257737506, f_bavail=244311638),
                 _HEADER + "overlay              1055762868  24812844 977246552   2% /\n", id="base-image-root"),
    pytest.param("/data", dict(f_bsize=4096, f_frsize=4096, f_blocks=16384, f_bfree=16384, f_bavail=16384),
                 _HEADER + "tmpfs                    65536         0     65536   0% /data\n", id="base-image-tmpfs"),
    pytest.param("/app/storage", dict(f_bsize=4096, f_frsize=4096, f_blocks=24415, f_bfree=24415, f_bavail=24415),
                 _HEADER + "tmpfs                    97660         0     97660   0% /app/storage\n",
                 id="vault-0.33.0-volume"),
    pytest.param("/app/storage",
                 dict(f_bsize=4096, f_frsize=4096, f_blocks=263940717, f_bfree=257737724, f_bavail=244311856),
                 _HEADER + "overlay              1055762868  24811972 977247424   2% /\n", id="vault-0.33.0-no-volume"),
]


def _run_inline(read, path, tmp_path, monkeypatch, statvfs=None):
    """Run a read's inline code here, as `python -B -c <code> <path>` runs it in the container (sys.argv[1] is the
    path), with os.statvfs answering `statvfs` for `path` and for nothing else."""
    assert read[:3] == ("python", "-B", "-c") and len(read) == 4, read
    if statvfs is not None:
        answer = types.SimpleNamespace(**statvfs)

        def fake_statvfs(asked):
            assert asked == path, asked
            return answer
        monkeypatch.setattr(os, "statvfs", fake_statvfs, raising=False)
    script = tmp_path / "inline_read.py"
    script.write_text(read[3], encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["-c", path])
    runpy.run_path(str(script), run_name="__main__")


# --- the counts are the ones df printed -------------------------------------------------------------------

@pytest.mark.parametrize("path, statvfs, df", RECORDED)
def test_the_volume_read_prints_the_counts_df_printed_from_the_same_numbers(path, statvfs, df, tmp_path, monkeypatch,
                                                                           capsys):
    _run_inline(dv.VOLUME_SPACE_READ, path, tmp_path, monkeypatch, statvfs)
    printed = capsys.readouterr().out
    columns = df.splitlines()[-1].split()[1:4]                  # 1024-blocks, Used, Available
    assert printed == " ".join(columns) + "\n"
    assert dv.parse_volume_space(printed) == _old_df_parser(df)
    assert dv.parse_volume_space(printed) is not None


def test_a_fragment_of_less_than_a_kib_is_rounded_as_the_images_df_rounds_it(tmp_path, monkeypatch, capsys):
    """The image's df (busybox) gives each count as fragments times the fragment size, rounded to the nearest KiB;
    a fragment size of 0 counts as the block size. On a fragment of 4096 bytes nothing is rounded (above)."""
    _run_inline(dv.VOLUME_SPACE_READ, "/app/storage", tmp_path, monkeypatch,
                dict(f_bsize=512, f_frsize=512, f_blocks=7, f_bfree=4, f_bavail=1))
    assert capsys.readouterr().out == "4 2 1\n"                 # 3584 B, 1536 B and 512 B, to the nearest KiB
    _run_inline(dv.VOLUME_SPACE_READ, "/app/storage", tmp_path, monkeypatch,
                dict(f_bsize=2048, f_frsize=0, f_blocks=10, f_bfree=4, f_bavail=3))
    assert capsys.readouterr().out == "20 12 6\n"


@pytest.mark.parametrize("printed, expected", [
    ("1048576 262144 786432\n", (262144 * 1024, 786432 * 1024, 1048576 * 1024)),
    ("1048576 262144 786432", (262144 * 1024, 786432 * 1024, 1048576 * 1024)),
    ("\n1048576 262144 786432\n\n", (262144 * 1024, 786432 * 1024, 1048576 * 1024)),
    ("a line before\n0 0 0\n", (0, 0, 0)),
])
def test_the_counts_are_read_from_the_last_line(printed, expected):
    assert dv.parse_volume_space(printed) == expected


@pytest.mark.parametrize("printed", [
    None, "", "\n \n", "1048576 262144", "1048576 262144 786432 25%", "1 2 3 4", "a b c", "-1 2 3", "1.5 2 3",
    "1 2 3x",
    _HEADER, _HEADER + "/dev/sda1 1048576 262144 786432 25% /app/storage\n", "1 2 3\nTraceback\n",
])
def test_anything_but_three_counts_is_unknown(printed):
    assert dv.parse_volume_space(printed) is None


def test_the_file_read_prints_the_files_bytes_as_they_are(tmp_path, monkeypatch, capsysbinary):
    """What `cat` printed: the bytes of the file, nothing added or decoded."""
    data = b"0.38.0\n\xff trailing\r\n"
    (tmp_path / "VERSION").write_bytes(data)
    _run_inline(dv.FILE_READ, str(tmp_path / "VERSION"), tmp_path, monkeypatch)
    assert capsysbinary.readouterr().out == data


def test_the_file_read_fails_on_a_missing_file(tmp_path, monkeypatch):
    """Where `cat` exited non-zero, so does the read: the version is then not taken from the container."""
    with pytest.raises(FileNotFoundError):
        _run_inline(dv.FILE_READ, str(tmp_path / "VERSION"), tmp_path, monkeypatch)


# --- what the two reads run ---------------------------------------------------------------------------------

def _program_after(argv, target):
    """The program `argv` runs in `target` (the word after the container or service name)."""
    return argv[list(argv).index(target) + 1]


def test_the_volume_read_runs_python_in_the_web_container_and_no_shell_tool(tmp_path, monkeypatch):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    asked = []

    def run_dc(*args, **kw):
        asked.append(args)
        return argparse.Namespace(returncode=0, stdout="1048576 262144 786432\n", stderr="")
    monkeypatch.setattr(tool, "_run_dc", run_dc)
    assert tool._volume_capacity() == (262144 * 1024, 786432 * 1024, 1048576 * 1024)
    assert asked == [("exec", "-T", "vault", *dv.VOLUME_SPACE_READ, "/app/storage")]
    assert _program_after(asked[0], "vault") == "python"
    assert not SHELL_TOOLS & set(asked[0])


def test_the_volume_read_asks_vault_api_when_vault_does_not_answer(tmp_path, monkeypatch):
    """The split layout and the local trial have no container `vault`: the read asks `vault-api` next, and runs
    the same program there."""
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    asked = []

    def run_dc(*args, **kw):
        asked.append(args)
        if args[2] == "vault":
            return argparse.Namespace(returncode=1, stdout="", stderr="service \"vault\" is not running")
        return argparse.Namespace(returncode=0, stdout="2048 1024 1000\n", stderr="")
    monkeypatch.setattr(tool, "_run_dc", run_dc)
    assert tool._volume_capacity() == (1024 * 1024, 1000 * 1024, 2048 * 1024)
    assert [args[2] for args in asked] == ["vault", "vault-api"]
    assert asked[1] == ("exec", "-T", "vault-api", *dv.VOLUME_SPACE_READ, "/app/storage")
    for args in asked:
        assert _program_after(args, args[2]) == "python" and not SHELL_TOOLS & set(args)


@pytest.mark.parametrize("answers", [
    [(1, ""), (1, "")],                         # neither container answers
    [(0, "garbage\n")],                         # an answer that is not three counts is not asked again
    [(1, ""), (0, "")],
], ids=["neither-answers", "vault-answers-garbage", "vault-api-answers-nothing"])
def test_the_volume_is_unknown_when_no_container_gives_counts(tmp_path, monkeypatch, answers):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    queue = list(answers)

    def run_dc(*args, **kw):
        code, out = queue.pop(0)
        return argparse.Namespace(returncode=code, stdout=out, stderr="")
    monkeypatch.setattr(tool, "_run_dc", run_dc)
    assert tool._volume_capacity() is None
    assert queue == []


def test_the_volume_is_unknown_when_docker_cannot_be_run(tmp_path, monkeypatch):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))

    def run_dc(*args, **kw):
        raise OSError("docker: not found")
    monkeypatch.setattr(tool, "_run_dc", run_dc)
    assert tool._volume_capacity() is None


def _deployment(tmp_path, profiles="combined"):
    (tmp_path / "VERSION").write_text("0.1.0\n", encoding="utf-8", newline="")
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=%s\nDOCKVAULT_IMAGE=%s\n" % (profiles, dv.LOCAL_IMAGE),
                                   encoding="utf-8", newline="")
    return dv.DockVault(dv.Palette(False), root=str(tmp_path))


@pytest.mark.parametrize("profiles, service", [("combined", "vault"), ("split", "vault-api")])
def test_the_version_read_runs_python_in_the_web_container_and_no_shell_tool(tmp_path, monkeypatch, profiles,
                                                                             service):
    tool = _deployment(tmp_path, profiles)
    asked = []

    def run(argv, **kw):
        asked.append(list(argv))
        return argparse.Namespace(returncode=0, stdout="0.7.3\n", stderr="")
    monkeypatch.setattr(dv.subprocess, "run", run)
    assert tool._running_version(profiles) == ("0.7.3", "the running container")
    assert asked == [["docker", "exec", service, *dv.FILE_READ, "/app/VERSION"]]
    assert _program_after(asked[0], service) == "python"
    assert not SHELL_TOOLS & set(asked[0])


def test_with_nothing_running_the_version_guess_runs_no_shell_tool(tmp_path, monkeypatch):
    """The exec fails, and the guess reads the stopped container's file with `docker cp`, which runs nothing in
    it."""
    tool = _deployment(tmp_path)
    asked = []

    def run(argv, **kw):
        asked.append(list(argv))
        return argparse.Namespace(returncode=1, stdout=b"" if argv[:2] == ["docker", "cp"] else "",
                                  stderr="No such container")
    monkeypatch.setattr(dv.subprocess, "run", run)
    version, source = tool._running_version("combined")
    assert (version, source) == ("0.1.0", "this checkout's VERSION file (nothing is running to ask)")
    assert asked == [["docker", "exec", "vault", *dv.FILE_READ, "/app/VERSION"],
                     ["docker", "cp", "vault:/app/VERSION", "-"]]
    for argv in asked:
        assert not SHELL_TOOLS & set(argv)


# --- every exec into the web container runs python -----------------------------------------------------------

# The database container runs the postgres image, not the vault's: what the tool runs there (psql, pg_isready,
# hostname, df) is that image's, and not held here. These helpers take that container as their first argument.
_DATABASE_HELPERS = ("probe_pg_password", "admin_bootstrap_done", "read_key_canary")
_DATABASE_PROGRAMS = {"psql", "pg_isready", "hostname", "df"}
# The cache's container is asked only through its shell, which runs its own redis-cli (the encryption status).
_CACHE_PROGRAMS = {"sh"}
# `docker exec` / `docker compose exec` options before the container that take a value.
_OPTIONS_WITH_A_VALUE = {"-e", "--env", "-u", "--user", "-w", "--workdir", "--index"}


def _tree():
    return ast.parse((ROOT / "dockvault.py").read_text(encoding="utf-8"))


def _module_tuples(tree):
    """NAME = ("...", ...) at module level, to follow a `*NAME` in an argv."""
    found = {}
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Tuple)):
            found[node.targets[0].id] = node.value.elts
    return found


class _ExecSites(ast.NodeVisitor):
    """Each argv in the tool that holds the word "exec": a list or tuple display, or a call's positional arguments.
    Kept with the function it is in, as (function node, line, the items after "exec")."""

    def __init__(self):
        self.functions, self.sites = [], []

    def visit_FunctionDef(self, node):
        self.functions.append(node)
        self.generic_visit(node)
        self.functions.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def _argv(self, items, node):
        for i, item in enumerate(items):
            if isinstance(item, ast.Constant) and item.value == "exec":
                self.sites.append((self.functions[-1] if self.functions else None, node.lineno, items[i + 1:]))

    def visit_List(self, node):
        self._argv(node.elts, node)
        self.generic_visit(node)

    visit_Tuple = visit_List

    def visit_Call(self, node):
        self._argv(node.args, node)
        self.generic_visit(node)


def _word(node, tuples):
    """The string an argv item is: a constant, or the first item of a `*NAME` module tuple. None otherwise."""
    if isinstance(node, ast.Starred) and isinstance(node.value, ast.Name) and node.value.id in tuples:
        node = tuples[node.value.id][0]
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _binds_service_to_the_web_container(function):
    """Whether every binding of `service` in `function` names the web container: `self._web_service(...)`, or a
    loop over ("vault", "vault-api")."""
    if function is None or any(arg.arg == "service" for arg in function.args.args + function.args.kwonlyargs):
        return False
    bindings = 0
    for node in ast.walk(function):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "service" for t in node.targets):
            bindings += 1
            value = node.value
            if not (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
                    and value.func.attr == "_web_service"):
                return False
        elif isinstance(node, ast.For) and isinstance(node.target, ast.Name) and node.target.id == "service":
            bindings += 1
            if not (isinstance(node.iter, ast.Tuple) and node.iter.elts and all(
                    isinstance(e, ast.Constant) and e.value in ("vault", "vault-api") for e in node.iter.elts)):
                return False
    return bindings > 0


def _classify(function, items, tuples):
    """(where, program) of one exec: where is "web" or "database"; raises AssertionError on an exec it cannot read,
    so a new shape of exec is looked at rather than passed over."""
    rest = list(items)
    while rest and isinstance(rest[0], ast.Constant) and str(rest[0].value).startswith("-"):
        rest = rest[2:] if rest[0].value in _OPTIONS_WITH_A_VALUE else rest[1:]
    assert len(rest) >= 2, "an exec with no container and program"
    target, program = rest[0], _word(rest[1], tuples)
    assert program is not None, "an exec whose program is not written in the argv"
    name = function.name if function is not None else None
    if isinstance(target, ast.Constant) and target.value == "vault-db":
        return "database", program
    if isinstance(target, ast.Name) and target.id == "DB_CONTAINER":
        return "database", program
    if isinstance(target, ast.Name) and target.id == "container" and name in _DATABASE_HELPERS:
        return "database", program
    if isinstance(target, ast.Constant) and target.value == "vault-redis":
        return "cache", program
    if isinstance(target, ast.Constant) and target.value in ("vault", "vault-api"):
        return "web", program
    if (isinstance(target, ast.Call) and isinstance(target.func, ast.Attribute)
            and target.func.attr == "_web_service"):
        return "web", program
    if isinstance(target, ast.Name) and target.id == "service" and _binds_service_to_the_web_container(function):
        return "web", program
    raise AssertionError("an exec into a container this test does not know: %s" % ast.dump(target))


def _exec_sites(tree):
    visitor = _ExecSites()
    visitor.visit(tree)
    tuples = _module_tuples(tree)
    sites = []
    for function, line, items in visitor.sites:
        try:
            where, program = _classify(function, items, tuples)
        except AssertionError as exc:
            raise AssertionError("dockvault.py line %d: %s" % (line, exc)) from None
        sites.append((line, function.name if function is not None else None, where, program))
    return sites


def test_every_exec_into_the_web_container_runs_python():
    """An allowlist by program: the web container is asked only by its Python, so its image needs no shell and no
    shell tool for what the tool asks of it."""
    tree = _tree()
    sites = _exec_sites(tree)
    words = sum(1 for node in ast.walk(tree) if isinstance(node, ast.Constant) and node.value == "exec")
    assert len(sites) == words, "a word 'exec' the scan does not read as an argv"
    web = [(line, function, program) for line, function, where, program in sites if where == "web"]
    assert [site for site in web if site[2] != "python"] == []
    database = {program for _line, _function, where, program in sites if where == "database"}
    assert database <= _DATABASE_PROGRAMS, database
    cache = {program for _line, _function, where, program in sites if where == "cache"}
    assert cache <= _CACHE_PROGRAMS, cache
    # The scan reads what it is for: the two reads, the web TLS probe, and the tools run by `python -m`.
    functions = [function for _line, function, _program in web]
    assert functions.count("_volume_capacity") == 2 and functions.count("_running_version") == 1
    assert "_print_web_tls" in functions and len(web) >= 10


def test_the_database_helpers_are_only_given_the_database_container():
    """What lets the test above count their execs as the database's: each call passes DB_CONTAINER."""
    tree = _tree()
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
             and node.func.id in _DATABASE_HELPERS + ("probe_fn",)]
    assert len(calls) >= 3
    for call in calls:
        assert isinstance(call.args[0], ast.Name) and call.args[0].id == "DB_CONTAINER", call.lineno
    defined = {node.name: node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    for name in _DATABASE_HELPERS:
        assert defined[name].args.args[0].arg == "container", name


@pytest.mark.parametrize("change, said", [
    (('*FILE_READ, "/app/VERSION"', '"cat", "/app/VERSION"'), "cat"),
    (('"exec", "-T", "vault", *VOLUME_SPACE_READ', '"exec", "-T", "vault", "df", "-kP"'), "df"),
    (('"exec", "-T", "vault-api", *VOLUME_SPACE_READ', '"exec", "-T", "vault-api", "sh", "-c"'), "sh"),
    (('"exec", "-T", self._web_service(profiles), *WEB_TLS_PROBE', '"exec", "-T", self._web_service(profiles), "ls"'),
     "ls"),
])
def test_the_scan_finds_a_shell_tool_put_back(change, said):
    """The scan, on a copy of the tool with one exec put back to a shell tool, finds it."""
    source = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    old, new = change
    assert source.count(old) == 1, old
    sites = _exec_sites(ast.parse(source.replace(old, new)))
    assert [program for _line, _function, where, program in sites if where == "web" and program != "python"] == [said]


def test_the_scan_refuses_an_exec_into_a_container_it_does_not_know():
    source = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    old = '"exec", "-T", "vault-api", *VOLUME_SPACE_READ'
    assert source.count(old) == 1
    with pytest.raises(AssertionError, match="does not know"):
        _exec_sites(ast.parse(source.replace(old, '"exec", "-T", "vault-sftp", *VOLUME_SPACE_READ')))
