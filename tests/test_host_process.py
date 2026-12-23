"""A program run beside the vault, in its container, ends before the vault does when memory runs out, and dockvault.py
says in words what happened (app/core/host_process.py)."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

import dockvault as dv
from app.core import host_process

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


# ---- what dockvault.py says --------------------------------------------------------------------------------------

class _Proc:
    def __init__(self, returncode, stdout=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, ""


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    return dv.DockVault(dv.Palette(False))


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
    assert "no memory left for it; the vault itself goes on then" in out
    assert "may or may not have been done. To see: " in out and shows in out
    assert "Is the deployment running" not in out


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
