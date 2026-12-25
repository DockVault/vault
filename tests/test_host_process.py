"""A program run beside the vault, in its container, ends before the vault does when memory runs out, and dockvault.py
says in words what happened. A command that finds too little memory free does nothing (app/core/host_process.py)."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

import dockvault as dv
from app.core import host_process, memory_limit

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
BESIDE = ("host_operator", "host_compliance", "host_tripwire", "audit_integrity", "healthcheck", "tls_probe",
          "internal_tls")

# Runs a module as `python -m` does, with goes_first replaced: it says whether the web app was loaded before it, and
# ends the program there.
_AS_A_PROGRAM = """
import runpy, sys
from app.core import host_process
def offered(*_):
    print("offered", "app.api.api_server" in sys.modules)
    sys.exit(42)
host_process.goes_first = offered
sys.argv = ["program"] + sys.argv[2:]
runpy.run_module("app.core." + {name!r}, run_name="__main__", alter_sys=True)
"""


def test_it_asks_to_be_the_first_to_end(tmp_path):
    own = tmp_path / "oom_score_adj"
    own.write_text("0\n")
    assert host_process.goes_first(str(own)) is True
    assert own.read_text() == "1000"


def test_a_system_that_knows_nothing_of_it_changes_nothing(tmp_path):
    assert host_process.goes_first(str(tmp_path / "none" / "oom_score_adj")) is False
    assert host_process.goes_first(str(tmp_path)) is False       # there, and not a file one can write


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux keeps this of each process")
def test_a_process_may_say_so_of_itself():
    said = subprocess.run(
        [sys.executable, "-c", "from app.core import host_process as h; print(h.goes_first());"
                               "print(open('/proc/self/oom_score_adj').read())"],
        cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert said.stdout.split() == ["True", "1000"], said.stderr[-800:]


@pytest.mark.parametrize("name", BESIDE)
def test_each_program_beside_the_vault_offers_itself_before_it_loads_anything(name):
    ran = subprocess.run([sys.executable, "-c", _AS_A_PROGRAM.format(name=name), "-", "status"],
                         cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert (ran.returncode, ran.stdout.split()) == (42, ["offered", "False"]), ran.stderr[-800:]


def test_a_preview_is_rendered_by_a_process_that_ends_first(monkeypatch):
    from app.core import preview_render
    started, said, start = [], [], preview_render._start_render_process

    def noted(command):
        started.append(start(command))
        return started[-1]

    real = host_process.goes_first
    monkeypatch.setattr(preview_render, "_start_render_process", noted)
    monkeypatch.setattr(host_process, "goes_first", lambda path: said.append((path, real(path))))
    preview_render.render_preview_document_within_limit("# Hello", "hello.md")
    assert said == [(f"/proc/{started[0].pid}/oom_score_adj", sys.platform.startswith("linux"))]


def test_every_program_dockvault_runs_beside_the_vault_is_one_of_them():
    text = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    assert set(re.findall(r'"python", (?:"-B", )?"-m", "app\.core\.(\w+)"', text)) <= set(BESIDE)
    assert f'TLS_MAKER = "app.core.{BESIDE[6]}"' in text


def test_the_vaults_own_servers_never_offer_themselves():
    for server in ("run_combined.py", "docker-entrypoint.py", "app/api/api_server.py", "app/api/admin_server.py",
                   "app/sftp/sftp_server.py"):
        assert "host_process" not in (ROOT / server).read_text(encoding="utf-8"), server


# ---- the look at free memory --------------------------------------------------------------------------------------

MIB = 1 << 20


class _Clock:
    def __init__(self):
        self.now, self.slept = 100.0, []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def _cgroup(tmp_path, limit=512 * MIB, used=300 * MIB, **stat):
    """The files of a container's memory, as the kernel shows them (cgroup version 2)."""
    at = tmp_path / "sys/fs/cgroup"
    at.mkdir(parents=True, exist_ok=True)
    (at / "memory.max").write_text(f"{limit}\n")
    (at / "memory.current").write_text(f"{used}\n")
    (at / "memory.stat").write_text("".join(f"{k} {v}\n" for k, v in stat.items()))
    return str(tmp_path)


@pytest.fixture(autouse=True)
def no_alarm(monkeypatch):
    """The test run's own time limit is an alarm."""
    from app.core import host_operator
    monkeypatch.setattr(host_operator, "_alarm_left", lambda: None)


def _look(root, clock=None, **kw):
    clock = clock or _Clock()
    return host_process.no_room(root=root, clock=clock, sleep=clock.sleep, **kw)


def test_with_the_memory_for_it_the_command_runs_at_once(tmp_path):
    clock = _Clock()
    assert _look(_cgroup(tmp_path, used=512 * MIB - 165 * MIB), clock) is None
    assert clock.slept == []


def test_without_it_nothing_is_done_and_the_answer_says_what_helps(tmp_path):
    clock = _Clock()
    refusal = _look(_cgroup(tmp_path, used=512 * MIB - 100 * MIB), clock)
    assert (refusal["ok"], refusal["reason"], refusal["needs_mib"], refusal["free_mib"]) == (
        False, "not_enough_memory", 165, 100)
    for said in ("Nothing was done", "when less is going on", "after a restart of the vault", "--anyway"):
        assert said in refusal["error"]
    assert 4.5 <= clock.now - 100.0 <= 5.5


def test_memory_the_system_takes_back_at_once_is_free(tmp_path):
    """A vault that has served files all day: its container is full, of files the system read and may drop."""
    assert _look(_cgroup(tmp_path, used=500 * MIB, file=200 * MIB, slab_reclaimable=10 * MIB)) is None
    # Files that live in memory are not such files: nothing can be taken back of them.
    assert _look(_cgroup(tmp_path, used=500 * MIB, file=200 * MIB, shmem=190 * MIB)) is not None


def test_what_the_command_uses_already_is_part_of_what_it_needs(tmp_path):
    root = _cgroup(tmp_path, used=512 * MIB - 150 * MIB)
    assert _look(root)["free_mib"] == 150
    status = tmp_path / memory_limit.OWN_STATUS
    status.parent.mkdir(parents=True)
    status.write_text(f"Name:\tpython\nRssAnon:\t{20 * 1024} kB\n")
    assert _look(root) is None


def test_room_that_comes_while_it_looks_is_enough(tmp_path):
    clock = _Clock()
    root = _cgroup(tmp_path, used=450 * MIB)

    def sleep(seconds):
        clock.sleep(seconds)
        if len(clock.slept) == 3:
            _cgroup(tmp_path, used=300 * MIB)
    assert host_process.no_room(root=root, clock=clock, sleep=sleep) is None
    assert len(clock.slept) == 3


def test_it_is_told_to_run_all_the_same(tmp_path):
    assert _look(_cgroup(tmp_path, used=510 * MIB), anyway=True) is None


@pytest.mark.parametrize("files", ["none", "no limit", "no use"])
def test_what_cannot_be_read_stops_nothing(tmp_path, files):
    root = _cgroup(tmp_path, used=510 * MIB)
    at = tmp_path / "sys/fs/cgroup"
    if files == "none":
        for f in at.iterdir():
            f.unlink()
    elif files == "no limit":
        (at / "memory.max").write_text("max\n")
        host = tmp_path / memory_limit.MEMINFO            # a host with little left: no reason to refuse either
        host.parent.mkdir(parents=True)
        host.write_text(f"MemTotal: {1024 * 1024} kB\nMemAvailable: {50 * 1024} kB\n")
    else:
        (at / "memory.current").unlink()
    assert _look(root) is None


def test_under_an_alarm_it_looks_once(tmp_path, monkeypatch):
    from app.core import host_operator
    monkeypatch.setattr(host_operator, "_alarm_left", lambda: 30.0)
    clock = _Clock()
    assert _look(_cgroup(tmp_path, used=510 * MIB), clock) is not None
    assert clock.slept == []


_REFUSES = """
import sys
from app.core import host_process
host_process.LOOKS_SECONDS = 0
real = host_process.no_room
host_process.no_room = lambda anyway=False: real(anyway, root={root!r})
import runpy
sys.argv = ["program"] + {argv!r}
try:
    runpy.run_module("app.core." + {name!r}, run_name="__main__", alter_sys=True)
finally:
    print("loaded", "app.api.api_server" in sys.modules, file=sys.stderr)
"""


@pytest.mark.parametrize("name, argv", [
    ("host_operator", ["restore-sftp", "--username", "ada", "--confirm-username", "ada"]),
    ("host_operator", ["admin-access"]),
    ("host_compliance", ["list"]),
    ("host_tripwire", ["test"]),
    ("audit_integrity", ["compact"]),
    ("audit_integrity", ["verify", "--json"]),
])
def test_each_command_answers_so_before_it_loads_the_web_app(tmp_path, name, argv):
    code = _REFUSES.format(root=_cgroup(tmp_path, used=500 * MIB), name=name, argv=argv)
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert done.returncode == 3, done.stderr
    answer = json.loads(done.stdout.strip().splitlines()[-1])
    assert answer["reason"] == "not_enough_memory" and "Nothing was done" in answer["error"]
    assert "loaded False" in done.stderr


def test_the_audit_check_as_text_says_it_to_a_person(tmp_path):
    code = _REFUSES.format(root=_cgroup(tmp_path, used=500 * MIB), name="audit_integrity", argv=["verify"])
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert done.returncode == 3 and done.stdout == ""
    assert "Not enough memory" in done.stderr and "{" not in done.stderr


# ---- what dockvault.py says --------------------------------------------------------------------------------------

class _Proc:
    def __init__(self, returncode, stdout=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, ""


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    return dv.DockVault(dv.Palette(False))


SHORT = {"ok": False, "reason": "not_enough_memory", "needs_mib": 165, "free_mib": 90,
         "error": "Not enough memory: 90 MiB. Nothing was done."}


def _short_of_memory(app, monkeypatch, **confirmed):
    """A vault that refuses for want of memory and does it with --anyway; what it was asked, and what the person was."""
    asked, questions = [], []

    def run(*args, **_):
        asked.append(args)
        return _Proc(0, json.dumps({"ok": True})) if "--anyway" in args else _Proc(3, json.dumps(SHORT))

    def confirm(prompt, pal, default=True):
        questions.append((prompt, default))
        return confirmed["yes"]
    monkeypatch.setattr(app, "_run_dc", run)
    monkeypatch.setattr(dv, "confirm", confirm)
    return asked, questions


TOOLS = [lambda a: a._run_account_tool("restore-sftp", "--username", "ada", "--confirm-username", "ada"),
         lambda a: a._run_case_tool("approve"), lambda a: a._run_tripwire_tool("test"),
         lambda a: a._audit_tool("compact")]


@pytest.mark.parametrize("run", TOOLS)
def test_where_memory_is_short_the_person_decides(app, monkeypatch, capsys, run):
    asked, questions = _short_of_memory(app, monkeypatch, yes=True)
    assert run(app) == {"ok": True}
    assert questions == [("Run it all the same?", False)]
    assert "Nothing was done." in capsys.readouterr().out
    assert asked[1] == asked[0] + ("--anyway",)


@pytest.mark.parametrize("run", TOOLS)
def test_a_person_who_says_no_changes_nothing(app, monkeypatch, run):
    asked, _questions = _short_of_memory(app, monkeypatch, yes=False)
    with pytest.raises(SystemExit) as end:
        run(app)
    assert end.value.code == 3 and len(asked) == 1


def test_what_was_decided_holds_for_the_rest_of_the_command(app, monkeypatch):
    _asked, questions = _short_of_memory(app, monkeypatch, yes=True)
    app._run_account_tool("list")
    app._run_account_tool("list")
    assert len(questions) == 1


@pytest.mark.parametrize("command, code, questions, runs", [
    (["accounts", "--action", "list", "--non-interactive"], 3, 0, 1),
    (["accounts", "--action", "list", "--non-interactive", "--anyway"], None, 0, 2),
    (["accounts", "--action", "list", "--anyway"], None, 0, 2),
])
def test_a_script_is_never_asked(monkeypatch, command, code, questions, runs):
    """main() hands the command line's two words on."""
    made = []
    real = dv.DockVault

    def make(pal):
        made.append(real(pal))
        made.append(_short_of_memory(made[0], monkeypatch, yes=True))
        return made[0]
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    monkeypatch.setattr(dv, "DockVault", make)
    try:
        ended = dv.main(command) or None
    except SystemExit as end:
        ended = end.code
    asked, said = made[1]
    assert ended == code and len(said) == questions and len(asked) == runs


def test_the_audit_check_asks_too(app, monkeypatch):
    asked, questions = _short_of_memory(app, monkeypatch, yes=True)
    app.audit(dv.build_parser().parse_args(["audit", "verify"]))
    assert len(questions) == 1 and "--anyway" in asked[-1] and len(asked) == 2


def test_a_line_of_status_neither_asks_nor_insists(app, monkeypatch):
    asked, questions = _short_of_memory(app, monkeypatch, yes=True)
    assert app._run_account_tool("status", quiet=True) == SHORT
    assert questions == [] and len(asked) == 1


def test_an_update_that_could_not_ask_for_want_of_memory_knows_that_it_did_not(app, monkeypatch):
    """What stands in the way of an older version is then unknown, not nothing: the question is put all the same where
    the person says so, and otherwise the update ends there."""
    asked, questions = _short_of_memory(app, monkeypatch, yes=False)
    with pytest.raises(SystemExit) as ended:
        app._downgrade_blockers("0.40.0")
    assert ended.value.code == 3 and len(questions) == len(asked) == 1

    asked, questions = _short_of_memory(app, monkeypatch, yes=True)
    monkeypatch.setattr(app, "_run_dc", lambda *a, **k: asked.append(a) or _Proc(3, json.dumps(SHORT)))
    assert app._downgrade_blockers("0.40.0") == (None, [], SHORT["error"], [])
    assert len(questions) == 1 and "--anyway" in asked[-1]


def _ended(app, monkeypatch, answer=""):
    asked = []
    monkeypatch.setattr(app, "_run_dc", lambda *a, **k: asked.append(a) or _Proc(137, answer))
    return asked


@pytest.mark.parametrize("run, shows", [
    (lambda a: a._run_account_tool("unlock", "--username", "ada", "--confirm-username", "ada"),
     "docker exec vault python -m app.core.host_operator lookup --username ada"),
    (lambda a: a._run_account_tool("approve", "--request-id", "7"), "python dockvault.py accounts --action list"),
    (lambda a: a._run_account_tool("admin-account", "make"), "python dockvault.py admin account list"),
    (lambda a: a._run_account_tool("admin-surface", "stop"), "python dockvault.py admin status"),
    (lambda a: a._run_account_tool("clear-admin-access"), "python dockvault.py admin access"),
    (lambda a: a._run_case_tool("approve"), "python dockvault.py cases --action list"),
    (lambda a: a._run_tripwire_tool("test"), "Activity in the web app"),
    (lambda a: a._audit_tool("compact"), "python dockvault.py audit verify"),
])
def test_whoever_ran_it_reads_what_happened_and_where_to_look(app, monkeypatch, capsys, run, shows):
    asked = _ended(app, monkeypatch)
    with pytest.raises(SystemExit) as end:
        run(app)
    out = capsys.readouterr().out
    assert end.value.code == 1 and len(asked) == 1               # the other layout's service is not asked as well
    assert "no memory left for it. As a rule the vault itself goes on; where memory was very short, it may have restarted too." in out
    assert "may or may not have been done. To see: " in out and shows in out
    assert "Is the deployment running" not in out


def test_a_question_before_a_way_back_that_was_ended_says_so(app, monkeypatch):
    asked = _ended(app, monkeypatch)
    offered, blockers, why, hints = app._downgrade_blockers("0.40.0")
    assert (offered, blockers, hints, len(asked)) == (None, [], [], 1)
    assert "The question was ended by the system" in why and "no memory left for it" in why


def test_what_only_reads_says_nothing_of_a_change(app, monkeypatch, capsys):
    _ended(app, monkeypatch)
    with pytest.raises(SystemExit):
        app.crypto()
    out = capsys.readouterr().out
    assert "no memory left for it" in out and "may or may not" not in out


def test_an_answer_that_came_before_the_end_counts(app, monkeypatch):
    """The answer goes out first, then the program waits for the emails it started: it may be ended in that wait."""
    _ended(app, monkeypatch, json.dumps({"ok": True, "account": "ada"}) + "\n")
    assert app._run_account_tool("unlock", "--username", "ada") == {"ok": True, "account": "ada"}


def test_a_line_of_status_stays_quiet_about_it(app, monkeypatch, capsys):
    _ended(app, monkeypatch)
    assert app._run_account_tool("status", quiet=True) is None
    assert capsys.readouterr().out == ""
