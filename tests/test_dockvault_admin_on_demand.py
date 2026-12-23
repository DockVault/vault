"""dockvault.py and the administration on demand (ADMIN_SURFACE=on_demand): the compose file that publishes its port on
this host's loopback, named only while .env serves it on demand; `admin start | stop | status`, which run the host
command in the web container; `admin account`, `admin account list` and `admin account remove`, its temporary
administrators; `admin access` and `admin access clear`; what setup writes for it; and the README's section on it,
whose commands the tool takes.

Offline: the container is a stand-in that records what it was asked and answers as the host command does
(app/core/host_operator.py, before_the_app); a clock that moves only when the tool sleeps stands in for time. The
publish itself on a real Docker host, and a browser through a real tunnel, are for the real-Docker lane: the one
test here that renders the compose files with Docker is marked docker.
"""
import argparse
import datetime
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("dockvault_admin_on_demand_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)
# The reader of `docker port`, kept before the fixture below stands in for it.
PUBLISHED_PORTS = dv.published_ports
REAL_ADMIN_PUBLISHED = dv.DockVault._admin_published

ON_DEMAND_FILE = ROOT / "deploy" / "docker-compose.admin-on-demand.yml"
SECURE_FILE = ROOT / "deploy" / "docker-compose.secure.yml"
PUBLISH = "127.0.0.1:${ADMIN_HOST_PORT:-${ADMIN_API_PORT:-8001}}:${ADMIN_API_PORT:-8001}"
ESC = chr(27)


GATEWAY = "172.18.0.1"


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch):
    """Nothing here asks Docker: the deployment network's gateway, where the running container publishes the
    administration, and whether the certificate issued itself are answered here (a test that needs another answer
    sets its own)."""
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)
    monkeypatch.setattr(dv.DockVault, "_network_gateways", lambda self: [GATEWAY])
    monkeypatch.setattr(dv.DockVault, "_admin_published",
                        lambda self, inside: [(dv.ADMIN_BIND, dv.admin_host_port(self._admin_env(lenient=True)))])
    monkeypatch.setattr(dv, "cert_self_issued", lambda path, **k: None)
    monkeypatch.setattr(dv, "published_ports", lambda *a, **k: pytest.fail("Docker was asked"))


def _until(minutes):
    """An end ``minutes`` from now, as the vault answers it."""
    return datetime.datetime.fromtimestamp(time.time() + minutes * 60, tz=datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _running(minutes=30, port=8001, **extra):
    return {"ok": True, "running": True, "starting": False, "stopping": False, "until": _until(minutes),
            "port": port, **extra}


def _starting(port=8001):
    return {"ok": True, "running": False, "starting": True, "stopping": False, "until": _until(30), "port": port}


OFF = {"ok": True, "running": False, "starting": False, "stopping": False, "until": None, "port": 8001}
STOPPING = {"ok": True, "running": True, "starting": False, "stopping": True, "until": _until(29), "port": 8001}
ACCESS = {"ok": True, "deployment": {"networks": ["gateway"], "hosts": []},
          "narrowing": {"networks": ["192.0.2.0/24"], "hosts": []},
          "stored": {"networks": ["192.0.2.0/24"], "hosts": None}, "locked": {"networks": False, "hosts": False},
          "warnings": ["ADMIN_ALLOWED_NETWORKS lists the container's gateway (172.18.0.1): it is safe only so."]}


# The host command's status when a test scripts none: it counts no temporary administrator.
STATUS = {"ok": True, "surface": "user"}


class _Tool:
    """Stands in for the host command in the container: records each call, answers from a script (a list is
    answered in turn, its last answer again once the others are used). The host command's status, which admin status
    asks for its counts, answers STATUS unless the script names it."""

    def __init__(self, answers):
        self.calls = []
        self.options = []        # each call's keyword arguments, beside its arguments in ``calls``
        self.answers = {k: list(v) if isinstance(v, list) else [v] for k, v in answers.items()}
        self.answers.setdefault("status", [STATUS])

    def __call__(self, *tool_args, **options):
        self.calls.append(list(tool_args))
        self.options.append(options)
        key = " ".join(tool_args[:2]) if tool_args[0] in ("admin-surface", "admin-account") else tool_args[0]
        queue = self.answers[key]
        return queue.pop(0) if len(queue) > 1 else queue[0]


class _Terminal(io.StringIO):
    """Stands in for the controlling terminal: what was written to it is kept in ``shown`` once it is closed."""

    def __init__(self, shown):
        super().__init__()
        self.shown = shown

    def close(self):
        self.shown.append(self.getvalue())
        super().close()


def _refusing_tool(*_a):
    raise AssertionError("the vault was asked")


class _Clock:
    """A clock that moves only when the tool sleeps."""

    def __init__(self):
        self.now, self.slept = 1000.0, []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def _app(tmp_path, monkeypatch, env_text, answers=None):
    (tmp_path / ".env").write_text(env_text, encoding="utf-8")
    app = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    tool = _Tool(answers or {})
    monkeypatch.setattr(app, "_run_account_tool", tool if answers is not None else _refusing_tool)
    clock = _Clock()
    app._admin_clock, app._admin_sleep = clock, clock.sleep
    # The terminal a one-time link is shown on: what it was given is in app.shown. A file is never written.
    app.shown = []
    monkeypatch.setattr(app, "_terminal", lambda: _Terminal(app.shown))
    monkeypatch.setattr(app, "_write_secret_file", lambda *a: pytest.fail("a file was written"))
    return app, tool, clock


ON_DEMAND_ENV = "SERVER_NAME=vault.example.com\nALLOWED_HOSTS='vault.example.com'\nADMIN_SURFACE=on_demand\n" \
                "ADMIN_ALLOWED_NETWORKS='gateway'\n"


def _admin(*argv):
    return dv.build_parser().parse_args(["admin", *argv])


# --- the compose files -------------------------------------------------------------------------------------------

def test_the_publish_is_in_the_on_demand_file_alone_and_binds_the_loopback_only():
    doc = yaml.safe_load(ON_DEMAND_FILE.read_text(encoding="utf-8"))
    assert set(doc) == {"services"}
    # The one-container service alone, its ports alone: it changes nothing else of the service it extends, and adds
    # nothing to the split layout's vault-api.
    assert doc["services"] == {"vault": {"ports": [PUBLISH]}}
    host, rest = doc["services"]["vault"]["ports"][0].split(":", 1)
    assert host == "127.0.0.1" == dv.ADMIN_BIND
    text = ON_DEMAND_FILE.read_text(encoding="utf-8")
    assert "binds 127.0.0.1 and nothing else" in text
    assert "0.0.0.0" not in text and "::" not in text.replace("://", "")


def test_the_secure_compose_never_publishes_the_administration():
    """The services every deployment starts from keep exactly the ports they had: the web port and SFTP for the
    one-container service, the web port alone for vault-api, and no word of the administration's port anywhere but
    in a comment. So a deployment that does not serve the administration on demand starts as before, whatever holds
    port 8001 on its host."""
    services = yaml.safe_load(SECURE_FILE.read_text(encoding="utf-8"))["services"]
    assert services["vault"]["ports"] == ["${WEB_BIND:+${WEB_BIND}:}${WEB_HOST_PORT:-443}:8000",
                                          "${SFTP_HOST_PORT:-2322}:2222"]
    assert services["vault-api"]["ports"] == ["${WEB_BIND:+${WEB_BIND}:}${WEB_HOST_PORT:-443}:8000"]
    assert services["vault-sftp"]["ports"] == ["${SFTP_HOST_PORT:-2322}:2222"]
    code = [ln.split("#", 1)[0] for ln in SECURE_FILE.read_text(encoding="utf-8").splitlines()]
    assert not [ln for ln in code if "ADMIN_" in ln or "8001" in ln]
    for name in ("docker-compose.secure.yml", "docker-compose.yml"):
        assert "ADMIN_" not in (ROOT / name).read_text(encoding="utf-8")


def _tool_at(tmp_path, env_text=None, with_file=True):
    if with_file:
        (tmp_path / "deploy").mkdir(exist_ok=True)
        shutil.copy(ON_DEMAND_FILE, tmp_path / "deploy" / ON_DEMAND_FILE.name)
    if env_text is not None:
        (tmp_path / ".env").write_text(env_text, encoding="utf-8")
    return dv.DockVault(dv.Palette(False), root=str(tmp_path))


def _plain_command(tmp_path, *args):
    return ["docker", "compose", "--env-file", os.path.join(str(tmp_path), ".env"),
            "-f", os.path.join(str(tmp_path), "docker-compose.secure.yml"), *args]


@pytest.mark.parametrize("env_text", [None, "", "ADMIN_SURFACE=combined\n", "COMPOSE_PROFILES=combined\n",
                                      "COMPOSE_PROFILES=split\n", "ADMIN_SURFACE=on-demand\n",
                                      "# ADMIN_SURFACE=on_demand\n", "ADMIN_SURFACE=combined\nADMIN_HOST_PORT=8001\n"])
def test_a_deployment_that_does_not_serve_it_on_demand_runs_compose_as_it_always_did(tmp_path, env_text):
    assert _tool_at(tmp_path, env_text)._dc("up", "-d") == _plain_command(tmp_path, "up", "-d")


@pytest.mark.parametrize("value", ["on_demand", " On_Demand ", "'on_demand'"])
def test_on_demand_every_compose_command_names_the_file_that_publishes_the_port(tmp_path, value):
    tool = _tool_at(tmp_path, "ADMIN_SURFACE=%s\n" % value)
    assert tool._dc("up", "-d") == _plain_command(tmp_path) + [
        "-f", os.path.join(str(tmp_path), "deploy", ON_DEMAND_FILE.name), "up", "-d"]
    assert tool._dc("exec", "-T", "vault")[-3:] == ["exec", "-T", "vault"]


def test_choosing_combined_again_takes_the_publish_away(tmp_path):
    tool = _tool_at(tmp_path, "ADMIN_SURFACE=on_demand\n")
    assert ON_DEMAND_FILE.name in " ".join(tool._dc("up"))
    tool._set_env_key(str(tmp_path / ".env"), "ADMIN_SURFACE", "combined")
    assert tool._dc("up") == _plain_command(tmp_path, "up")


def test_a_checkout_without_the_file_runs_compose_as_before(tmp_path):
    """An older checkout (a source update to a release from before the file): no file to name, nothing named."""
    tool = _tool_at(tmp_path, "ADMIN_SURFACE=on_demand\n", with_file=False)
    assert tool._dc("up") == _plain_command(tmp_path, "up")


def _render(tmp_path, *files, **env):
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    probe = subprocess.run(["docker", "compose", "version"], capture_output=True, text=True, timeout=60)
    if probe.returncode != 0:
        pytest.skip("the docker compose plugin is not installed")
    (tmp_path / "deploy").mkdir(exist_ok=True)
    for rel in ("docker-compose.secure.yml", "deploy/docker-compose.secure.yml", "deploy/" + ON_DEMAND_FILE.name):
        shutil.copy(ROOT / rel, tmp_path / rel)
    (tmp_path / ".env").write_text("".join("%s=%s\n" % kv for kv in env.items()), encoding="utf-8")
    run_env = {k: v for k, v in os.environ.items() if not k.startswith(("ADMIN_", "COMPOSE_", "WEB_", "SFTP_"))}
    run_env["VAULT_DB_PASSWORD"] = "renderonly"
    argv = ["docker", "compose", "--env-file", str(tmp_path / ".env")]
    for name in files:
        argv += ["-f", name]
    r = subprocess.run(argv + ["config", "--format", "json"], cwd=str(tmp_path), env=run_env, capture_output=True,
                       text=True, timeout=90)
    assert r.returncode == 0, r.stderr[:800]
    return json.loads(r.stdout)["services"]


@pytest.mark.docker
def test_compose_renders_the_publish_on_the_loopback_only_on_demand(tmp_path):
    both = ("docker-compose.secure.yml", "deploy/" + ON_DEMAND_FILE.name)
    plain = _render(tmp_path, "docker-compose.secure.yml", COMPOSE_PROFILES="combined")
    assert [(p.get("host_ip"), p["published"], p["target"]) for p in plain["vault"]["ports"]] == [
        (None, "443", 8000), (None, "2322", 2222)]
    merged = _render(tmp_path, *both, COMPOSE_PROFILES="combined")
    assert [(p.get("host_ip"), p["published"], p["target"]) for p in merged["vault"]["ports"]] == [
        (None, "443", 8000), (None, "2322", 2222), ("127.0.0.1", "8001", 8001)]
    assert {k: v for k, v in merged["vault"].items() if k != "ports"} == \
        {k: v for k, v in plain["vault"].items() if k != "ports"}
    moved = _render(tmp_path, *both, COMPOSE_PROFILES="combined", ADMIN_API_PORT="8101", ADMIN_HOST_PORT="9443")
    assert (moved["vault"]["ports"][-1]["host_ip"], moved["vault"]["ports"][-1]["published"],
            moved["vault"]["ports"][-1]["target"]) == ("127.0.0.1", "9443", 8101)
    split = _render(tmp_path, *both, COMPOSE_PROFILES="split")
    assert "vault" not in split
    assert [(p.get("host_ip"), p["published"]) for p in split["vault-api"]["ports"]] == [(None, "443")]


# --- admin status, start and stop ----------------------------------------------------------------------------------

def test_the_menu_has_an_administration_group_and_the_command_exists():
    assert "admin" in {k for k, _ in dv.MENU}
    assert all(ord(ch) < 128 for ch in dict(dv.MENU)["admin"] + "".join(label for _k, label in dv.ADMIN_ACTIONS))
    assert [k for k, _ in dv.ADMIN_ACTIONS] == ["start", "stop", "status", "access", "access-clear", "account",
                                                "account-list", "account-remove"]
    assert "Administration" in dv.__doc__


def test_status_while_it_runs_says_until_when_and_how_to_reach_it(tmp_path, monkeypatch, capsys):
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface status": _running(30)})
    app.admin(_admin("status"))
    out = capsys.readouterr().out
    assert tool.calls == [["admin-surface", "status"], ["status"]]
    assert "The administration is running until " in out and " UTC (" in out and "30 minutes left" in out
    assert "published on this server's loopback only (127.0.0.1:8001)" in out
    assert "127.0.0.1 vault.example.com" in out and "https://vault.example.com:8001" in out
    assert "Do not accept that warning" in out and "password and a code from your authenticator app" in out
    assert "temporary administrator" not in out


def test_the_tunnel_goes_to_the_servers_ssh_address_not_the_name_the_hosts_line_maps_here():
    """The hosts-file line sends the vault's name to the operator's own computer: an ssh command to that name, opened
    again while the line is there, would go nowhere."""
    text = "\n".join(dv.admin_reach_lines({"SERVER_NAME": "vault.example.com"}, 8001))
    assert "ssh -L 8001:127.0.0.1:8001 <user>@<ssh-address>" in text
    assert "@vault.example.com" not in text
    assert "with this server's SSH address (its IP address, or another name than vault.example.com: the hosts-file " \
           "line below sends vault.example.com to your own computer" in text


def test_the_reach_lines_follow_the_host_port_the_address_and_the_host_list(tmp_path, monkeypatch, capsys):
    env = ON_DEMAND_ENV + "ADMIN_API_PORT=8101\nADMIN_HOST_PORT=9443\nADMIN_SURFACE_URL='https://vault.example.com:9443'\n"
    app, _tool, _ = _app(tmp_path, monkeypatch, env, {"admin-surface status": _running(5, port=8101)})
    app.admin(_admin("status"))
    out = capsys.readouterr().out
    assert "ssh -L 9443:127.0.0.1:9443" in out and "https://vault.example.com:9443" in out
    assert "At its own address (ADMIN_SURFACE_URL): https://vault.example.com:9443" in out
    assert "8001" not in out and "listens on port" not in out
    lines = dv.admin_reach_lines({"SERVER_NAME": "vault.example.com", "ADMIN_ALLOWED_HOSTS": "admin.example.com"},
                                 8001)
    assert "https://admin.example.com:8001" in " ".join(lines)
    assert any("ADMIN_ALLOWED_HOSTS lists admin.example.com" in line for line in lines)
    lines = dv.admin_reach_lines({"SERVER_NAME": "vault.example.com", "ADMIN_ALLOWED_HOSTS": "*.example.com"}, 8001)
    assert "https://vault.example.com:8001" in " ".join(lines) and "ADMIN_ALLOWED_HOSTS lists" not in " ".join(lines)
    ip = " ".join(dv.admin_reach_lines({"SERVER_NAME": "203.0.113.9"}, 8001))
    assert "a tunnel cannot give a browser" in ip and "ssh -L" not in ip


def test_status_says_when_the_running_vault_listens_on_another_port_than_env_says(tmp_path, monkeypatch, capsys):
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV + "ADMIN_API_PORT=8101\n",
                         {"admin-surface status": _running(10, port=8001)})
    app.admin(_admin("status"))
    assert "listens on port 8001 inside the container, and .env says 8101" in capsys.readouterr().out


@pytest.mark.parametrize("answer, words", [(OFF, "The administration is off."),
                                           (STOPPING, "stopping: the stop was taken"),
                                           (_starting(), "The administration is starting, to run until ")])
def test_status_in_words(tmp_path, monkeypatch, capsys, answer, words):
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface status": answer})
    app.admin(_admin("status"))
    out = capsys.readouterr().out
    assert words in out and "ssh -L" not in out


def test_the_end_in_utc_and_here_and_the_minutes_left():
    ends = datetime.datetime(2026, 11, 29, 14, 30, tzinfo=datetime.timezone.utc)
    here = ends.astimezone()
    said = dv.admin_until_words("2026-11-29T14:30:00Z", now=ends.timestamp() - 30 * 60 + 5)
    assert said.startswith("until 2026-11-29 14:30 UTC (") and said.endswith("), 30 minutes left")
    assert here.strftime("%H:%M") in said and ("%s here" % here.strftime("%H:%M")) in said
    assert dv.admin_until_words("2026-11-29T14:30:00Z", now=ends.timestamp() - 29 * 60 - 40).endswith(
        ", 30 minutes left")
    assert dv.admin_until_words("2026-11-29T14:30:00Z", now=ends.timestamp() - 29 * 60 - 20).endswith(
        ", 29 minutes left")
    assert dv.admin_until_words("2026-11-29T14:30:00Z", now=ends.timestamp() - 60).endswith(", 1 minute left")
    assert dv.admin_until_words("2026-11-29T14:30:00Z", now=ends.timestamp() - 30).endswith("less than a minute left")
    assert dv.admin_until_words("2026-11-29T14:30:00Z", now=ends.timestamp() + 5).endswith("its time is up")
    assert dv.admin_until_words("tomorrow") is None and dv.admin_until_words(None) is None


@pytest.mark.parametrize("minutes, env_extra", [("0", ""), ("121", ""), ("31", "ADMIN_ON_DEMAND_MAX_MINUTES=30\n"),
                                                ("abc", ""), ("1.5", ""), ("-3", ""), (" ", ""), ("+5", ""),
                                                ("\u00b2", "")])
def test_minutes_outside_the_limit_are_refused_before_the_vault_is_asked(tmp_path, monkeypatch, capsys, minutes,
                                                                         env_extra):
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV + env_extra)      # the vault is never asked
    with pytest.raises(SystemExit) as stopped:
        app.admin(_admin("start", "--minutes", minutes, "--non-interactive"))
    assert stopped.value.code == 2
    out = capsys.readouterr().out
    assert "The minutes must be a whole number from 1 to %d" % (30 if env_extra else 120) in out
    assert "Nothing was started." in out


@pytest.mark.parametrize("argv, said", [
    (("stop", "--minutes", "5"), "--minutes goes with admin start only"),
    (("stop", "--anyway"), "--anyway does not go with admin stop"),
    (("status", "clear"), "clear goes with admin access only"),
    (("account", "clear"), "clear goes with admin access only"),
    (("start", "--confirm", "clear-admin-access"), "--confirm goes with admin access clear only"),
    (("status", "remove"), "remove goes with admin account only"),
    (("access", "list"), "list goes with admin account only"),
    (("account", "--username", "run-admin-0123456789abcdef0123"), "--username goes with admin account remove only"),
    (("account", "list", "--username", "run-admin-0123456789abcdef0123"),
     "--username goes with admin account remove only"),
    (("status", "--username", "run-admin-0123456789abcdef0123"), "--username goes with admin account remove only"),
    (("account", "remove", "--confirm-username", "run-admin-0123456789abcdef0123"),
     "--confirm-username goes with admin account remove --username NAME only"),
    (("account", "remove", "--minutes", "5"), "--minutes goes with admin start only"),
    (("account", "remove", "--link-taken"), "--link-taken goes with admin account remove --username NAME only"),
    (("account", "--link-taken"), "--link-taken goes with admin account remove --username NAME only")])
def test_arguments_that_do_not_go_together_are_refused_before_the_vault_is_asked(tmp_path, monkeypatch, capsys,
                                                                                 argv, said):
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV)
    with pytest.raises(SystemExit) as stopped:
        app.admin(_admin(*argv))
    assert stopped.value.code == 2 and said in capsys.readouterr().out


def test_a_start_that_serves_at_once_says_how_to_reach_it(tmp_path, monkeypatch, capsys):
    app, tool, clock = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface start": _running(45)})
    app.admin(_admin("start", "--minutes", "45"))
    out = capsys.readouterr().out
    assert tool.calls == [["admin-surface", "start", "--minutes", "45"]] and clock.slept == []
    assert "The administration is running until " in out and "ssh -L 8001:127.0.0.1:8001" in out


def test_a_start_refused_for_want_of_memory_says_so_with_a_status_of_its_own(tmp_path, monkeypatch, capsys):
    """Mutation: status 2 as for every refusal: caught."""
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface start": {
        "ok": False, "reason": "not_enough_memory", "error": "Not enough memory: the administration needs more."}})
    with pytest.raises(SystemExit) as stopped:
        app.admin(_admin("start", "--minutes", "30"))
    assert stopped.value.code == 3 and "Not enough memory" in capsys.readouterr().out


def test_anyway_is_handed_to_the_vault(tmp_path, monkeypatch):
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface start": _running(30)})
    app.admin(_admin("start", "--minutes", "30", "--anyway"))
    assert tool.calls == [["admin-surface", "start", "--minutes", "30", "--anyway"]]


def test_a_start_answered_starting_is_asked_again_until_it_runs(tmp_path, monkeypatch, capsys):
    app, tool, clock = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {
        "admin-surface start": _starting(), "admin-surface status": [_starting(), _starting(), _running(30)]})
    app.admin(_admin("start", "--minutes", "30"))
    out = capsys.readouterr().out
    assert tool.calls == [["admin-surface", "start", "--minutes", "30"]] + [["admin-surface", "status"]] * 3
    assert clock.slept == [dv.ADMIN_START_POLL_SECONDS] * 3
    assert "The administration is running until " in out and "https://vault.example.com:8001" in out


def test_the_wait_for_a_start_is_bounded(tmp_path, monkeypatch, capsys):
    app, tool, clock = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {
        "admin-surface start": _starting(), "admin-surface status": _starting()})
    with pytest.raises(SystemExit) as stopped:
        app.admin(_admin("start", "--minutes", "30"))
    assert stopped.value.code == 1
    asked = [c for c in tool.calls if c == ["admin-surface", "status"]]
    assert clock.now - 1000.0 == dv.ADMIN_START_WAIT_SECONDS
    assert len(asked) == dv.ADMIN_START_WAIT_SECONDS // dv.ADMIN_START_POLL_SECONDS
    out = capsys.readouterr().out
    assert "still starting after 60 s" in out and "ssh -L" not in out


def test_the_wait_is_bounded_whatever_the_clock_does():
    asked = []
    still = _starting()
    done = dv.admin_wait_until_running(lambda: asked.append(1) or still, still, clock=lambda: 0.0,
                                       sleep=lambda _s: None)
    assert done is still and len(asked) == dv.ADMIN_START_WAIT_SECONDS // dv.ADMIN_START_POLL_SECONDS + 1


def test_a_start_whose_process_ended_says_it_did_not_start(tmp_path, monkeypatch, capsys):
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {
        "admin-surface start": _starting(), "admin-surface status": OFF})
    with pytest.raises(SystemExit) as stopped:
        app.admin(_admin("start", "--minutes", "30"))
    assert stopped.value.code == 1
    out = capsys.readouterr().out
    assert "The administration is off." in out and "It did not start" in out and "docker logs vault" in out


def test_a_refusal_prints_the_vaults_sentence_cleaned_and_exits_2(tmp_path, monkeypatch, capsys):
    said = ("This deployment serves the administration at its web address (ADMIN_SURFACE=combined): there is no "
            "administration on demand to start, stop or ask about. Nothing was done.")
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {
        "admin-surface start": {"ok": False, "error": said + ESC + "]0;owned" + chr(7)},
        "admin-surface status": {"ok": False, "error": said}, "admin-surface stop": {"ok": False, "error": said}})
    for argv in (("start", "--minutes", "10"), ("status",), ("stop",)):
        with pytest.raises(SystemExit) as stopped:
            app.admin(_admin(*argv))
        assert stopped.value.code == 2
        out = capsys.readouterr().out
        assert said in out and ESC not in out and chr(7) not in out
    assert [c[:2] for c in tool.calls] == [["admin-surface", "start"], ["admin-surface", "status"],
                                           ["admin-surface", "stop"]]


def test_a_start_while_it_runs_says_the_run_is_left_as_it_is(tmp_path, monkeypatch, capsys):
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV,
                         {"admin-surface start": _running(12, already_running=True)})
    app.admin(_admin("start", "--minutes", "60"))
    out = capsys.readouterr().out
    assert "It was running already: the run is left as it is" in out and "12 minutes left" in out


@pytest.mark.parametrize("env_extra, typed, sent", [("", "", "30"), ("ADMIN_ON_DEMAND_MAX_MINUTES=20\n", "", "20"),
                                                    ("", "15", "15"), ("", "120", "120")])
def test_interactively_the_minutes_are_asked_with_their_default(tmp_path, monkeypatch, env_extra, typed, sent):
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV + env_extra, {"admin-surface start": _running(5)})
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or typed)
    app.admin(_admin("start"))
    assert tool.calls == [["admin-surface", "start", "--minutes", sent]]
    assert "For how many minutes (1 to %s) [%s]" % ("20" if env_extra else "120", "20" if env_extra else "30") \
        in asked[0]


def test_unattended_the_default_minutes_are_used(tmp_path, monkeypatch):
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface start": _running(30)})
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("asked"))
    app.admin(_admin("start", "--non-interactive"))
    assert tool.calls == [["admin-surface", "start", "--minutes", "30"]]


@pytest.mark.parametrize("answer, words", [(OFF, "The administration is off. Its sessions end with it."),
                                           (STOPPING, "The administration is stopping: the stop was taken")])
def test_stop(tmp_path, monkeypatch, capsys, answer, words):
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface stop": answer})
    app.admin(_admin("stop"))
    assert tool.calls == [["admin-surface", "stop"]] and words in capsys.readouterr().out


def test_the_menu_entries_run_the_same(tmp_path, monkeypatch, capsys):
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface stop": OFF,
                                                                "admin-surface status": OFF})
    typed = iter(["2", "3"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(typed))
    app.admin(None)
    app.admin(None)
    assert tool.calls == [["admin-surface", "stop"], ["admin-surface", "status"], ["status"]]
    assert "Administration" in capsys.readouterr().out
    assert app.handler("admin") == app.admin


def test_the_command_line_reaches_the_handler(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(dv.DockVault, "admin", lambda self, args=None: seen.append(
        (args.admin_action, args.admin_what, args.minutes, args.confirm, args.username, args.confirm_username,
         args.link_taken)))
    assert dv.main(["admin", "start", "--minutes", "30"]) == 0
    assert dv.main(["admin", "access", "clear", "--confirm", "clear-admin-access"]) == 0
    assert dv.main(["admin", "account"]) == 0
    assert dv.main(["admin", "account", "list"]) == 0
    assert dv.main(["admin", "account", "remove", "--username", "run-admin-0123456789abcdef0123",
                    "--confirm-username", "run-admin-0123456789abcdef0123"]) == 0
    name = "run-admin-0123456789abcdef0123"
    assert seen == [("start", None, "30", None, None, None, False),
                    ("access", "clear", None, "clear-admin-access", None, None, False),
                    ("account", None, None, None, None, None, False), ("account", "list", None, None, None, None, False),
                    ("account", "remove", None, None, name, name, False)]
    assert dv.build_parser().parse_args(["admin", "account", "remove", "--username", name, "--confirm-username", name,
                                         "--link-taken"]).link_taken is True
    with pytest.raises(SystemExit):
        dv.build_parser().parse_args(["admin", "restart"])


def test_the_tool_runs_the_host_command_in_the_web_container(tmp_path, monkeypatch):
    """The answers above come from the host command itself, run through the same path as the accounts tool's."""
    app = _tool_at(tmp_path, ON_DEMAND_ENV)
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    seen = []

    def run_dc(*args, **_kw):
        seen.append(args)
        return type("R", (), {"returncode": 0, "stdout": json.dumps(OFF) + "\n", "stderr": ""})()
    monkeypatch.setattr(app, "_run_dc", run_dc)
    app.admin(_admin("status"))
    assert seen == [("exec", "-T", "vault", "python", "-m", "app.core.host_operator", "admin-surface", "status"),
                    ("exec", "-T", "vault", "python", "-m", "app.core.host_operator", "status")]


# --- admin account: the temporary administrators -----------------------------------------------------------------

DRAWN = "run-admin-0123456789abcdef0123"
TOKEN = "q7Lm2-Xw_9zR4tY8uP0aB3cD6eF1gH5iJ"


def _made(minutes=15, **extra):
    return {"ok": True, "username": DRAWN, "path": "/#reset=" + TOKEN, "token_expires_at": _until(minutes),
            "run_id": "0" * 32, "run_until": _until(30), "told": 2, **extra}


def _removed(**counts):
    return {"ok": True, **{"removed": 0, "disabled": 0, "kept": 0, "not_removed": 0, "left_over": 0,
                           "kept_current": 0, **counts}}


LISTING = {"ok": True, "run_id": "1" * 32, "left_over": 1, "last_run": None, "accounts": [
    {"username": "run-admin-ffffffffffffffffffff", "run_id": "2" * 32, "current": False, "active": False,
     "link_used": True, "set_up": True, "made_at": "2026-12-14T09:00:00Z"},
    {"username": DRAWN, "run_id": "1" * 32, "current": True, "active": True, "link_used": False, "set_up": False,
     "made_at": "2026-12-15T10:00:00Z"}]}


def _clock_words(until):
    """The end as the tool writes it: with the local date where the local day is not UTC's."""
    ends = datetime.datetime.strptime(until, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    here = ends.astimezone()
    day = "" if here.date() == ends.date() else here.strftime("%Y-%m-%d ")
    return "%s UTC (%s%s here)" % (ends.strftime("%H:%M"), day, here.strftime("%H:%M"))


def test_admin_account_prints_the_name_link_and_end(tmp_path, monkeypatch, capsys):
    """The name and what to do with the link go to the output; the link, whole, goes to the terminal alone, built on
    the address the operator opens the administration at, and never to a file."""
    made = _made()
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface status": _running(30),
                                                                "admin-account make": made})
    app.admin(_admin("account"))
    out = " ".join(capsys.readouterr().out.split())
    assert tool.calls == [["admin-surface", "status"], ["admin-account", "make"]]
    assert app.shown == ["\n  One-time link for %s (shown once, on this terminal only):\n    "
                         "https://vault.example.com:8001/#reset=%s\n\n" % (DRAWN, TOKEN)]
    assert TOKEN not in out and "#reset=" not in out
    assert "Made the temporary administrator %s for this run." % DRAWN in out
    assert ("Open it once, within 15 minutes, to choose its password. It signs in only at the administration, only "
            "until %s, asks for an authenticator app at its first sign-in, and is deleted when the administration "
            "closes. Anyone who has this link before you can use it." % _clock_words(made["run_until"])) in out
    assert "The other administrators were told (2)." in out


@pytest.mark.parametrize("env_extra, published, link", [
    ("ADMIN_HOST_PORT=9443\n", None, "https://vault.example.com:9443/#reset="),
    ("", [("127.0.0.1", 9600)], "https://vault.example.com:9600/#reset="),
    ("ADMIN_SURFACE_URL='https://admin.example.com:9443/'\n", None, "https://admin.example.com:9443/#reset="),
    ("ADMIN_ALLOWED_HOSTS='admin.example.com'\n", None, "https://admin.example.com:8001/#reset=")])
def test_the_link_is_built_on_the_address_the_administration_is_opened_at(tmp_path, monkeypatch, capsys, env_extra,
                                                                          published, link):
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV + env_extra, {"admin-surface status": _running(30),
                                                                             "admin-account make": _made(minutes=4)})
    if published is not None:
        monkeypatch.setattr(app, "_admin_published", lambda inside: published)
    app.admin(_admin("account"))
    assert link + TOKEN + "\n" in app.shown[0]
    assert "Open it once, within 4 minutes, to choose its password." in capsys.readouterr().out


@pytest.mark.parametrize("answer, said", [
    (OFF, "The administration on demand is not running. Start it first: python dockvault.py admin start --minutes N."),
    (STOPPING, "The administration on demand is not running. Start it first: python dockvault.py admin start "
               "--minutes N."),
    (_starting(), "The administration is still starting: ask again once python dockvault.py admin status says it "
                  "runs.")])
def test_admin_account_refuses_before_asking_when_not_running(tmp_path, monkeypatch, capsys, answer, said):
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface status": answer})
    with pytest.raises(SystemExit) as stopped:
        app.admin(_admin("account"))
    assert stopped.value.code == 2
    out = " ".join(capsys.readouterr().out.split())
    assert said + " Nothing was made." in out
    # The terminal was taken first, and closed with nothing written to it.
    assert tool.calls == [["admin-surface", "status"]] and app.shown == [""]


def test_admin_account_refuses_before_asking_without_a_terminal_or_a_publish(tmp_path, monkeypatch, capsys):
    """The link goes to a terminal only: with none to show it on, nothing is made, and the vault is not asked anything.
    Nor while the running container does not publish the administration, which nothing then reaches."""
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface status": _running(30)})
    monkeypatch.setattr(app, "_terminal", lambda: None)
    monkeypatch.setattr(dv, "on_windows", lambda: False)
    with pytest.raises(SystemExit) as stopped:
        app.admin(_admin("account"))
    assert stopped.value.code == 2
    out = " ".join(capsys.readouterr().out.split())
    assert ("No terminal to show its one-time link on: the link goes to a terminal only, never to this output or to a "
            "file. Run it in a terminal on this server. Nothing was made.") in out
    assert "winpty" not in out
    assert tool.calls == []
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface status": _running(30)})
    monkeypatch.setattr(app, "_admin_published", lambda inside: [])
    with pytest.raises(SystemExit) as stopped:
        app.admin(_admin("account"))
    assert stopped.value.code == 2
    assert "does not publish it on this server's loopback" in capsys.readouterr().out
    assert tool.calls == [["admin-surface", "status"]] and app.shown == [""]


def test_a_refused_make_prints_the_vaults_sentence_and_shows_nothing(tmp_path, monkeypatch, capsys):
    said = "The administration ends in under two minutes. Stop it and start it again for longer."
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {
        "admin-surface status": _running(1), "admin-account make": {"ok": False, "error": said + ESC + "[31m"}})
    with pytest.raises(SystemExit) as stopped:
        app.admin(_admin("account"))
    assert stopped.value.code == 2
    out = capsys.readouterr().out
    assert said in out and ESC not in out
    assert tool.calls == [["admin-surface", "status"], ["admin-account", "make"]] and app.shown == [""]


@pytest.mark.parametrize("change", [{"path": "/#reset=" + TOKEN + "\n" + ESC + "]0;x"}, {"path": "https://x/#reset=a"},
                                    {"path": None}, {"username": "admin"}, {"username": DRAWN.upper()}])
def test_an_answer_without_a_name_and_a_link_of_their_form_stops_and_shows_nothing(tmp_path, monkeypatch, capsys,
                                                                                   change):
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface status": _running(30),
                                                                 "admin-account make": _made(**change)})
    with pytest.raises(SystemExit) as stopped:
        app.admin(_admin("account"))
    assert stopped.value.code == 1
    out = capsys.readouterr().out
    assert "python dockvault.py admin account list" in out and TOKEN not in out and ESC not in out
    assert app.shown == [""]


def test_the_name_the_tool_takes_is_the_vaults_drawn_form():
    source = (ROOT / "app" / "core" / "run_admins.py").read_text(encoding="utf-8")
    assert 'DRAWN = re.compile(r"%s")' % dv.RUN_ADMIN_NAME.pattern in source
    assert dv.RUN_ADMIN_NAME.fullmatch(DRAWN) and not dv.RUN_ADMIN_NAME.fullmatch(DRAWN.upper())


def test_admin_status_counts_left_over_accounts(tmp_path, monkeypatch, capsys):
    """admin status says how many temporary administrators the run has and how many earlier runs left, when either
    is above 0, running or not; nothing when the deployment cannot count them."""
    for counts, said in (({"current": 1, "left_over": 2}, "1 temporary administrator(s) for this run; 2 left over"),
                         ({"current": 0, "left_over": 2}, "0 temporary administrator(s) for this run; 2 left over"),
                         ({"current": 1, "left_over": 0}, "1 temporary administrator(s) for this run; 0 left over")):
        for answer in (_running(30), OFF):
            app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {
                "admin-surface status": answer, "status": dict(STATUS, temporary_administrators=counts)})
            app.admin(_admin("status"))
            out = " ".join(capsys.readouterr().out.split())
            assert said + " from earlier runs (python dockvault.py admin account remove)" in out
            assert tool.calls == [["admin-surface", "status"], ["status"]]
            # The counts are asked quietly: a host command that fails leaves the line out, not admin status.
            assert tool.options[1] == {"quiet": True}
    for counts in ({"current": 0, "left_over": 0}, None, "x"):
        app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {
            "admin-surface status": _running(30), "status": dict(STATUS, temporary_administrators=counts)})
        app.admin(_admin("status"))
        assert "temporary administrator" not in capsys.readouterr().out
    # A status the host command does not answer leaves the line out and fails nothing.
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface status": _running(30),
                                                                 "status": None})
    app.admin(_admin("status"))
    out = capsys.readouterr().out
    assert "temporary administrator" not in out and "ERROR" not in out


def test_the_counts_are_asked_quietly(tmp_path, monkeypatch, capsys):
    """The host command's status is asked without failing admin status: no Docker, or no answer, leaves the line
    out."""
    app = _tool_at(tmp_path, ON_DEMAND_ENV)
    monkeypatch.setattr(dv, "docker_available", lambda: (False, "not here"))
    assert app._run_account_tool("status", quiet=True) is None
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    monkeypatch.setattr(app, "_run_dc", lambda *a, **k: type("R", (), {"stdout": "no answer"})())
    assert app._run_account_tool("status", quiet=True) is None
    assert "ERROR" not in capsys.readouterr().out
    with pytest.raises(SystemExit):
        app._run_account_tool("status")


def test_admin_account_remove_asks_the_name_again(tmp_path, monkeypatch, capsys):
    """By name, the name is typed again (or given again with --confirm-username) and passed on so; the vault checks
    it again. A name that differs, or none given unattended, removes nothing and the vault is not asked."""
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-account remove": _removed(removed=1)})
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or DRAWN)
    app.admin(_admin("account", "remove", "--username", DRAWN))
    assert "Type its name again to remove it" in asked[0]
    assert tool.calls == [["admin-account", "remove", "--username", DRAWN, "--confirm-username", DRAWN]]
    assert "Removed 1 temporary administrator(s)." in capsys.readouterr().out
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-account remove": _removed(removed=1)})
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("asked"))
    app.admin(_admin("account", "remove", "--username", DRAWN, "--confirm-username", DRAWN, "--non-interactive"))
    assert tool.calls == [["admin-account", "remove", "--username", DRAWN, "--confirm-username", DRAWN]]
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-account remove": _removed(removed=1)})
    app.admin(_admin("account", "remove", "--username", DRAWN, "--confirm-username", DRAWN, "--link-taken"))
    assert tool.calls == [["admin-account", "remove", "--username", DRAWN, "--confirm-username", DRAWN,
                           "--link-taken"]]
    assert "Activity records that its link was used by someone else" in capsys.readouterr().out
    for argv, typed, said in (
            (("--username", DRAWN), DRAWN[:-1], "The name typed again does not match. Nothing was removed."),
            (("--username", DRAWN, "--non-interactive"), None,
             "Give the name again with --confirm-username to remove it. Nothing was removed."),
            (("--username", "admin"), "admin",
             "admin is not a temporary administrator's name (run-admin- and 20 lowercase hex characters). Nothing was "
             "removed.")):
        app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV)       # the vault is never asked
        monkeypatch.setattr("builtins.input", lambda prompt="", typed=typed: typed if typed is not None
                            else pytest.fail("asked"))
        with pytest.raises(SystemExit) as stopped:
            app.admin(_admin("account", "remove", *argv))
        assert stopped.value.code == 2
        assert said in " ".join(capsys.readouterr().out.split())


def test_admin_account_remove_with_no_name_removes_only_those_left_over(tmp_path, monkeypatch, capsys):
    kept = ("1 account(s) of the running administration were left: name each to remove it (--username). 1 account(s) "
            "kept by a legal hold or a compliance case: not deleted.")
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-account remove": _removed(
        removed=2, disabled=1, left_over=1, kept_current=1, message=kept + ESC + "]0;x" + chr(7))})
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("asked"))
    app.admin(_admin("account", "remove"))
    out = " ".join(capsys.readouterr().out.split())
    assert tool.calls == [["admin-account", "remove"]]
    assert out.index("This removes only the temporary administrators left over from earlier runs") < out.index(
        "Removed 2 temporary administrator(s).")
    assert kept in out and ESC not in out and chr(7) not in out
    assert ("1 left over from earlier runs is still there: see Activity for why, and run python dockvault.py admin "
            "account remove again later.") in out
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-account remove": _removed()})
    app.admin(_admin("account", "remove"))
    out = capsys.readouterr().out
    assert "Removed 0 temporary administrator(s)." in out and "see Activity" not in out


def test_admin_account_list_in_words(tmp_path, monkeypatch, capsys):
    hostile = dict(LISTING["accounts"][1], username=DRAWN + ESC + "]0;x")
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-account list": dict(
        LISTING, accounts=[LISTING["accounts"][0], hostile])})
    app.admin(_admin("account", "list"))
    out = " ".join(capsys.readouterr().out.split())
    assert tool.calls == [["admin-account", "list"]]
    assert "Temporary administrators: 1 of this run, 1 left over from earlier runs." in out
    assert ("run-admin-ffffffffffffffffffff: an earlier run; switched off; its link was used; authenticator app set "
            "up; made 2026-12-14T09:00:00Z") in out
    assert (DRAWN + ": this run; active; its link not used yet; no authenticator app yet; made "
            "2026-12-15T10:00:00Z") in out and ESC not in out
    assert "Remove those left over: python dockvault.py admin account remove (Activity says why each was left)." in out
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-account list": {
        "ok": True, "run_id": None, "left_over": 0, "accounts": [],
        "last_run": {"accounts_changed": 3, "administration_changed": 1}}})
    app.admin(_admin("account", "list"))
    out = " ".join(capsys.readouterr().out.split())
    assert "There is no temporary administrator." in out and "Remove those left over" not in out
    assert ("The last run's temporary administrators made 3 change(s) to other accounts and 1 to the administration, "
            "its security or compliance: Activity has each, under their names.") in out


def test_the_menu_makes_lists_and_removes(tmp_path, monkeypatch, capsys):
    """The top menu's and the admin command's own menu (python dockvault.py admin, with no action) alike: remove asks
    for a name, and none removes those left over."""
    for start in (lambda app: app.admin(None), lambda app: app.admin(_admin())):
        app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {
            "admin-surface status": _running(30), "admin-account make": _made(), "admin-account list": LISTING,
            "admin-account remove": _removed(removed=1)})
        typed = iter(["6", "7", "8", "", "8", DRAWN, DRAWN])
        asked = []
        monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or next(typed))
        for _ in range(4):
            start(app)
        assert tool.calls == [["admin-surface", "status"], ["admin-account", "make"], ["admin-account", "list"],
                              ["admin-account", "remove"],
                              ["admin-account", "remove", "--username", DRAWN, "--confirm-username", DRAWN]]
        assert len([p for p in asked if "A temporary administrator's name to remove it" in p]) == 2, asked
        assert TOKEN not in capsys.readouterr().out and TOKEN in app.shown[0]


@pytest.mark.parametrize("windows, console, device", [(False, False, "/dev/tty"), (False, True, "/dev/tty"),
                                                      (True, True, "CON"), (True, False, None)])
def test_the_terminal_is_the_controlling_one_and_never_a_file(monkeypatch, windows, console, device):
    """/dev/tty, or on Windows CON while standard input is a console, opened to write; None when there is none (no file
    stands in). CON opens on Windows for a console nobody sees as well: for standard input that is a pipe or a file
    (Git Bash's own window gives a program pipes) the terminal is None, and nothing is opened."""
    monkeypatch.setattr(dv, "on_windows", lambda: windows)
    monkeypatch.setattr(dv, "stdin_is_a_console", lambda: console)
    assert dv.terminal_device() == device
    opened = []

    def fake_open(path, mode="r", **kw):
        opened.append((path, mode))
        raise OSError("no terminal")
    monkeypatch.setattr("builtins.open", fake_open)
    app = dv.DockVault(dv.Palette(False), root=".")
    assert app._terminal() is None
    assert opened == ([(device, "w")] if device else [])


class _Kernel32:
    """Stands in for kernel32 as ctypes loads it: the standard input's handle (``handle``), and whether GetConsoleMode
    answers for it (``console``). Records which handle was asked for and which was asked about."""

    class _Function:
        """A function of the DLL: called through ``answer``, and takes argtypes and restype as ctypes' do."""

        def __init__(self, answer):
            self.answer = answer

        def __call__(self, *args):
            return self.answer(*args)

    def __init__(self, handle, console):
        self.handle, self.console, self.asked = handle, console, []
        self.GetStdHandle = self._Function(self._std_handle)
        self.GetConsoleMode = self._Function(self._console_mode)

    def _std_handle(self, which):
        self.asked.append(("GetStdHandle", which))
        return self.handle

    def _console_mode(self, handle, _mode):
        self.asked.append(("GetConsoleMode", handle))
        return 1 if self.console else 0


@pytest.mark.parametrize("handle, console, answer", [(7, True, True), (7, False, False), (None, True, False)])
def test_standard_input_is_a_console_when_windows_says_so(monkeypatch, handle, console, answer):
    """Asked of Windows itself: GetConsoleMode on the standard input's handle (STD_INPUT_HANDLE, (DWORD)-10). No handle
    is no console. kernel32 is loaded on its own, so the types set on it change no other caller's."""
    pytest.importorskip("ctypes.wintypes")
    import ctypes
    kernel32, loaded = _Kernel32(handle, console), []
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **k: loaded.append((name, k)) or kernel32, raising=False)
    monkeypatch.setattr(dv, "on_windows", lambda: True)
    assert dv.stdin_is_a_console() is answer
    assert loaded == [("kernel32", {"use_last_error": True})]
    assert kernel32.asked[0] == ("GetStdHandle", 0xFFFFFFF6) and dv.STD_INPUT_HANDLE == (-10) & 0xFFFFFFFF
    assert kernel32.asked[1:] == ([("GetConsoleMode", handle)] if handle else [])
    # Typed as Windows declares them, so a handle is never cut to 32 bits.
    from ctypes import wintypes
    assert kernel32.GetStdHandle.restype is wintypes.HANDLE
    assert kernel32.GetConsoleMode.argtypes[0] is wintypes.HANDLE


def test_standard_input_is_a_console_only_on_windows_and_never_raises(monkeypatch):
    """Anywhere but Windows, no, and Windows is not asked; on Windows a failure to ask is a no, never an error."""
    import ctypes

    def no_kernel32(*_a, **_k):
        raise OSError("no kernel32")
    monkeypatch.setattr(ctypes, "WinDLL", no_kernel32, raising=False)
    monkeypatch.setattr(dv, "on_windows", lambda: False)
    assert dv.stdin_is_a_console() is False
    monkeypatch.setattr(dv, "on_windows", lambda: True)
    assert dv.stdin_is_a_console() is False
    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **k: _Kernel32(7, True), raising=False)
    monkeypatch.setattr(dv, "on_windows", lambda: False)
    assert dv.stdin_is_a_console() is False


def _as_on_windows(monkeypatch, app, console):
    """The tool as on Windows, its standard input a console (``console``) or not: the real _terminal, and CON a
    stand-in whose text is kept. Returns (what was opened, what was shown)."""
    import types
    opened, shown = [], []
    real_open = open

    def fake_open(path, *a, **k):
        if path in ("CON", "/dev/tty"):
            opened.append(path)
            return _Terminal(shown)
        return real_open(path, *a, **k)
    monkeypatch.setattr(dv, "on_windows", lambda: True)
    monkeypatch.setattr(dv, "stdin_is_a_console", lambda: console)
    monkeypatch.setattr("builtins.open", fake_open)
    monkeypatch.setattr(app, "_terminal", types.MethodType(dv.DockVault._terminal, app))
    return opened, shown


def test_on_windows_the_link_goes_to_the_console_standard_input_is(tmp_path, monkeypatch, capsys):
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface status": _running(30),
                                                                "admin-account make": _made()})
    opened, shown = _as_on_windows(monkeypatch, app, console=True)
    app.admin(_admin("account"))
    assert opened == ["CON"]
    assert shown == ["\n  One-time link for %s (shown once, on this terminal only):\n    "
                     "https://vault.example.com:8001/#reset=%s\n\n" % (DRAWN, TOKEN)]
    assert tool.calls == [["admin-surface", "status"], ["admin-account", "make"]]
    assert TOKEN not in capsys.readouterr().out


def test_on_windows_with_no_console_it_refuses_before_asking_anything(tmp_path, monkeypatch, capsys):
    """Standard input that is no console (a pipe, as Git Bash's own window gives, or a file): CON would take the link
    where nobody sees it, so nothing is made, the vault is not asked, and the refusal says where it can run."""
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface status": _running(30),
                                                                "admin-account make": _made()})
    opened, shown = _as_on_windows(monkeypatch, app, console=False)
    with pytest.raises(SystemExit) as stopped:
        app.admin(_admin("account"))
    assert stopped.value.code == 2
    out = " ".join(capsys.readouterr().out.split())
    assert ("No terminal to show its one-time link on: the link goes to a terminal only, never to this output or to a "
            "file. Run it in a terminal on this server. On Windows that is a console you type in: run it from "
            "PowerShell, cmd or Windows Terminal. Nothing was made.") in out
    assert "winpty" not in out and "Git Bash" not in out
    assert tool.calls == [] and opened == [] and shown == []


# --- status ------------------------------------------------------------------------------------------------------

def _status_answer(**view):
    return {"ok": True, "surface": "user", "admin_surface": {"running": False, "stopping": False, "until": None,
                                                             **view}}


def test_status_says_whether_it_runs_on_demand_only(tmp_path, monkeypatch):
    printed = []
    asked = []
    app = _tool_at(tmp_path, ON_DEMAND_ENV)
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    monkeypatch.setattr(app, "_print_sign_in_lines", lambda env: None)
    monkeypatch.setattr("builtins.print", lambda *a, **k: printed.append(" ".join(str(x) for x in a)))

    def run_dc(*args, **_kw):
        asked.append(args)
        out = json.dumps(_status_answer(running=True, until=_until(20))) if "status" in args else ""
        return type("R", (), {"returncode": 0, "stdout": out, "stderr": ""})()
    monkeypatch.setattr(app, "_run_dc", run_dc)
    app._print_status("combined")
    line = next(p for p in printed if "Administration now:" in p)
    assert "running until " in line and "20 minutes left" in line
    assert ("exec", "-T", "vault", "python", "-m", "app.core.host_operator", "status") in asked
    printed.clear()
    asked.clear()
    (tmp_path / ".env").write_text("SERVER_NAME=vault.example.com\n", encoding="utf-8")
    app._print_status("combined")
    assert not [p for p in printed if "Administration now:" in p]
    assert not [a for a in asked if "exec" in a]


def test_status_says_the_split_layout_cannot_run_it_and_asks_nothing(tmp_path, monkeypatch):
    printed, asked = [], []
    app = _tool_at(tmp_path, ON_DEMAND_ENV + "COMPOSE_PROFILES=split\n")
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    monkeypatch.setattr(app, "_print_sign_in_lines", lambda env: None)
    monkeypatch.setattr("builtins.print", lambda *a, **k: printed.append(" ".join(str(x) for x in a)))
    monkeypatch.setattr(app, "_run_dc", lambda *a, **k: asked.append(a) or type("R", (), {"stdout": ""})())
    app._print_status("split")
    assert any("the split layout cannot run it on demand" in p for p in printed)
    assert not [a for a in asked if "exec" in a]


def test_setup_says_the_split_layout_cannot_run_it(tmp_path, capsys):
    _setup(tmp_path, "--admin-surface", "on_demand", "--split")
    assert "the split layout cannot run the administration on demand" in capsys.readouterr().out
    _setup(tmp_path, "--admin-surface", "on_demand")
    assert "split layout" not in capsys.readouterr().out


@pytest.mark.parametrize("answer, said", [
    (_status_answer(), "off (python dockvault.py admin start --minutes N runs it)"),
    (_status_answer(running=True, stopping=True, until=_until(3)), "stopping"),
    ({"ok": True, "surface": "combined"}, "applies at the next start"),
    ({"ok": False, "error": "x"}, None), (None, None), ({"ok": True, "surface": "user"}, None)])
def test_the_status_line(answer, said):
    line = dv.admin_status_line(answer)
    assert (line is None) if said is None else (said in line[0])


# --- admin access --------------------------------------------------------------------------------------------------

def test_access_shows_the_rule_as_the_vault_reads_it(tmp_path, monkeypatch, capsys):
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-access": ACCESS})
    app.admin(_admin("access"))
    out = capsys.readouterr().out
    assert tool.calls == [["admin-access"]]
    assert ".env ADMIN_ALLOWED_NETWORKS:   gateway" in out and ".env ADMIN_ALLOWED_HOSTS:      any host (empty)" in out
    assert "Narrowed in Settings, Security: networks 192.0.2.0/24; hosts not narrowed" in out
    assert "Warning: ADMIN_ALLOWED_NETWORKS lists the container's gateway" in out


def test_a_locked_narrowing_is_shown_set_aside(tmp_path, monkeypatch, capsys):
    locked = dict(ACCESS, narrowing={"networks": [], "hosts": []}, locked={"networks": True, "hosts": True})
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-access": locked})
    app.admin(_admin("access"))
    out = capsys.readouterr().out
    assert "networks not narrowed" in out
    assert "The narrowing of networks stored (192.0.2.0/24) is set aside while SETTINGS_LOCKED_KEYS locks it" in out
    assert "The narrowing of hosts" not in out


@pytest.mark.parametrize("argv", [("access", "clear", "--non-interactive"),
                                  ("access", "clear", "--confirm", "yes"),
                                  ("access", "clear", "--confirm", "Clear-Admin-Access"),
                                  ("access", "clear", "--confirm", "clear-admin-access-now")])
def test_clearing_is_refused_unless_its_name_is_typed_again(tmp_path, monkeypatch, capsys, argv):
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV)          # the vault is never asked
    with pytest.raises(SystemExit) as stopped:
        app.admin(_admin(*argv))
    assert stopped.value.code == 2 and "Nothing was cleared." in capsys.readouterr().out


def test_clearing_with_its_name_runs_the_host_command(tmp_path, monkeypatch, capsys):
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"clear-admin-access": dict(
        ACCESS, cleared=["networks"], narrowing={"networks": [], "hosts": []})})
    app.admin(_admin("access", "clear", "--confirm", "clear-admin-access", "--non-interactive"))
    assert tool.calls == [["clear-admin-access", "--confirm", "clear-admin-access"]]
    assert "Cleared the narrowing of networks. Every administrator was told" in capsys.readouterr().out


@pytest.mark.parametrize("typed, cleared", [("clear-admin-access", True), (" clear-admin-access ", True),
                                            ("", False), ("yes", False), ("clear", False)])
def test_interactively_the_rule_is_shown_and_the_name_typed(tmp_path, monkeypatch, capsys, typed, cleared):
    app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-access": ACCESS, "clear-admin-access": dict(
        ACCESS, cleared=[], message="Nothing was narrowed, so nothing was cleared.")})
    monkeypatch.setattr("builtins.input", lambda prompt="": typed)
    if cleared:
        app.admin(_admin("access", "clear"))
    else:
        with pytest.raises(SystemExit):
            app.admin(_admin("access", "clear"))
    out = capsys.readouterr().out
    assert tool.calls[0] == ["admin-access"] and "Where the administration may be reached from" in out
    assert (tool.calls[1:] == [["clear-admin-access", "--confirm", "clear-admin-access"]]) is cleared
    if cleared:
        assert "Nothing was narrowed, so nothing was cleared." in out


# --- setup ---------------------------------------------------------------------------------------------------------

def _setup(tmp_path, *flags):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = dv.build_parser().parse_args(["setup", "--non-interactive", "--server-name", "vault.example.com",
                                         "--admin-password", "Strong-Pass-1234", *flags])
    return tool._collect_setup_config(args)


def _env(cfg):
    return dv.parse_env("\n".join(dv.build_env_lines(cfg)))


def test_on_demand_setup_allows_the_gateway_when_the_list_is_empty_and_says_why(tmp_path, capsys):
    env = _env(_setup(tmp_path, "--admin-surface", "on_demand"))
    assert env["ADMIN_SURFACE"] == "on_demand" and env["ADMIN_ALLOWED_NETWORKS"] == "gateway"
    out = capsys.readouterr().out
    assert "ADMIN_ALLOWED_NETWORKS=gateway" in out and "Docker's port publishing (127.0.0.1:8001 only)" in out
    assert dv.admin_surface_env_problems(env) == []
    assert "ADMIN_HOST_PORT" not in env


@pytest.mark.parametrize("networks", ["192.0.2.0/24", "gateway,192.0.2.0/24", "172.18.0.1"])
def test_setup_never_overwrites_a_list_the_operator_wrote(tmp_path, capsys, networks):
    env = _env(_setup(tmp_path, "--admin-surface", "on_demand", "--admin-allowed-networks", networks))
    assert env["ADMIN_ALLOWED_NETWORKS"] == networks
    assert "is never started while that list is empty" not in capsys.readouterr().out


def test_combined_setup_leaves_the_networks_and_the_host_port_alone(tmp_path, capsys):
    env = _env(_setup(tmp_path))
    assert "ADMIN_ALLOWED_NETWORKS" not in env and "ADMIN_SURFACE" not in env and "ADMIN_HOST_PORT" not in env
    env = _env(_setup(tmp_path, "--admin-surface", "combined", "--admin-host-port", "9443"))
    assert "ADMIN_ALLOWED_NETWORKS" not in env and "ADMIN_HOST_PORT" not in env
    assert "--admin-host-port is not written" in capsys.readouterr().out


@pytest.mark.parametrize("flags, written", [(("--admin-host-port", "9443"), "9443"),
                                            (("--admin-host-port", "8001"), None),
                                            (("--admin-api-port", "8101", "--admin-host-port", "8101"), None),
                                            (("--admin-api-port", "8101", "--admin-host-port", "8001"), "8001")])
def test_the_host_port_is_written_only_when_it_is_not_the_containers(tmp_path, flags, written):
    env = _env(_setup(tmp_path, "--admin-surface", "on_demand", *flags))
    assert env.get("ADMIN_HOST_PORT") == written


def test_setup_refuses_a_host_port_that_is_none(tmp_path):
    for port in ("0", "65536"):
        with pytest.raises(SystemExit):
            _setup(tmp_path, "--admin-surface", "on_demand", "--admin-host-port", port)
    assert "ADMIN_HOST_PORT must be a port" in " ".join(dv.admin_surface_env_problems(
        {"ADMIN_SURFACE": "on_demand", "ADMIN_HOST_PORT": "nope"}))
    assert dv.admin_surface_env_problems({"ADMIN_SURFACE": "combined", "ADMIN_HOST_PORT": "nope"}) == []


def test_a_new_set_keeps_the_host_port_and_the_flags_not_applied_say_it(tmp_path):
    kept = _env(dv.new_set_config({"SERVER_NAME": "v", "ADMIN_SURFACE": "on_demand", "ADMIN_HOST_PORT": "9443"},
                                  "dockvault-vault-b1", "b1"))
    assert kept["ADMIN_HOST_PORT"] == "9443"
    # Read only on demand, so written only on demand.
    assert "ADMIN_HOST_PORT" not in _env(dv.new_set_config({"SERVER_NAME": "v", "ADMIN_HOST_PORT": "9443"},
                                                           "dockvault-vault-b2", "b2"))
    args = dv.build_parser().parse_args(["setup", "--admin-host-port", "9443"])
    assert dv.admin_surface_flags_not_applied(args, {"ADMIN_SURFACE": "on_demand"}) == ["--admin-host-port 9443"]
    assert dv.admin_surface_flags_not_applied(args, {"ADMIN_HOST_PORT": "9443"}) == []
    assert dv.admin_surface_flags_not_applied(args, {"ADMIN_API_PORT": "9443"}) == []


def test_interactive_setup_asks_for_a_free_port_on_the_loopback(tmp_path, monkeypatch):
    asked, probed = [], []

    def fake_ask(prompt, pal, default=None):
        return {"Public DNS name": "vault.example.com", "Choose 1/2": "2"}.get(
            next((k for k in ("Public DNS name", "Choose 1/2") if prompt.startswith(k)), ""), default or "")

    def fake_prompt(pal, label, default, ask_fn=None, free_fn=None):
        asked.append((label, default))
        if label.startswith("Administration"):
            assert free_fn(8001) is False and free_fn(8002) is True
            return 8002
        return default

    def fake_port_free(port, host="0.0.0.0"):
        probed.append((port, host))
        return port != 8001

    monkeypatch.setattr(dv, "ask", fake_ask)
    monkeypatch.setattr(dv, "ask_secret", lambda *a, **k: "")
    monkeypatch.setattr(dv, "confirm", lambda prompt, pal, default=True: prompt.startswith("Serve the administration"))
    monkeypatch.setattr(dv, "prompt_free_port", fake_prompt)
    monkeypatch.setattr(dv, "port_free", fake_port_free)
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    cfg = tool._collect_setup_config(argparse.Namespace())
    assert ("Administration (on demand; this host's loopback only)", 8001) in asked
    assert probed == [(8001, "127.0.0.1"), (8002, "127.0.0.1")]
    env = _env(cfg)
    assert (env["ADMIN_SURFACE"], env["ADMIN_HOST_PORT"], env["ADMIN_ALLOWED_NETWORKS"]) == ("on_demand", "8002",
                                                                                            "gateway")


def _setup_rerun(tmp_path, monkeypatch, env_text, busy):
    """A setup re-run over an existing .env, with nothing run: what it says before it starts the stack, and the
    compose command the start would run (the on-demand file is in the checkout, as it is in every checkout)."""
    (tmp_path / "deploy").mkdir(exist_ok=True)
    shutil.copy(ON_DEMAND_FILE, tmp_path / "deploy" / ON_DEMAND_FILE.name)
    (tmp_path / ".env").write_text(env_text, encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    printed, events = [], []
    monkeypatch.setattr("builtins.print", lambda *a, **k: printed.append(" ".join(str(x) for x in a)))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "_cert_pair_present", lambda *a, **k: True)
    monkeypatch.setattr(dv, "refresh_renewal_hook", lambda *a, **k: (None, ""))
    monkeypatch.setattr(dv, "apply_cert_owner", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "cert_readable_by_app_uid", lambda *a, **k: True)
    monkeypatch.setattr(dv, "port_free", lambda port, host="0.0.0.0": (port, host) not in busy)
    monkeypatch.setattr(dv, "containers_publishing", lambda port, **k: [])
    monkeypatch.setattr(tool, "_passkey_addresses", lambda: None)
    monkeypatch.setattr(tool, "_guard_db_secret", lambda env, **k: True)
    monkeypatch.setattr(tool, "_note_host_log_driver", lambda: None)
    monkeypatch.setattr(tool, "_resolve_rerun_image_source", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_strip_spent_admin_password", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_print_setup_summary", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: events.append(tool._dc("up", "-d")) or True)
    tool.setup(argparse.Namespace(no_start=False, non_interactive=True))
    return printed, events


BASE_ENV = ("ENCRYPTION_KEY='%s'\nJWT_SECRET_KEY='%s'\nVAULT_DB_PASSWORD='%s'\nSERVER_NAME='vault.example.com'\n"
            "ALLOWED_HOSTS='vault.example.com'\nCOMPOSE_PROFILES=combined\nDEPLOYMENT_ID=d1\n"
            % (dv.gen_fernet_key(), dv.gen_hex(32), dv.gen_hex(16)))


def test_a_combined_deployment_starts_as_before_with_its_admin_port_taken(tmp_path, monkeypatch):
    printed, events = _setup_rerun(tmp_path, monkeypatch, BASE_ENV, busy={(8001, "127.0.0.1"), (8001, "0.0.0.0")})
    assert events == [_plain_command(tmp_path, "up", "-d")]
    assert not [p for p in printed if "8001" in p]


def test_an_on_demand_setup_says_when_the_admin_port_is_taken_and_names_the_file(tmp_path, monkeypatch):
    env = BASE_ENV + "ADMIN_SURFACE=on_demand\nADMIN_ALLOWED_NETWORKS='gateway'\nADMIN_HOST_PORT=9443\n"
    printed, events = _setup_rerun(tmp_path, monkeypatch, env, busy={(9443, "127.0.0.1")})
    assert ON_DEMAND_FILE.name in " ".join(events[0])
    assert any(("WARNING: " + dv.ADMIN_PORT_TAKEN % 9443) in p for p in printed)
    assert "Port 9443 on this host's loopback is already in use" in dv.ADMIN_PORT_TAKEN % 9443
    printed, _events = _setup_rerun(tmp_path, monkeypatch, env, busy=set())
    assert not [p for p in printed if "already in use" in p]


def test_env_example_documents_the_host_port_beside_the_containers():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    block = text[text.index("# ADMIN_API_PORT=8001"):text.index("# ADMIN_ON_DEMAND_MAX_MINUTES=120")]
    assert "\n# ADMIN_HOST_PORT=\n" in block and "127.0.0.1 alone" in block
    assert "deploy/docker-compose.admin-on-demand.yml" in block and "Read by Docker Compose, not by the vault" in block
    assert "python dockvault.py admin start --minutes N" in text


# --- the README ----------------------------------------------------------------------------------------------------

def _readme():
    return (ROOT / "README.md").read_text(encoding="utf-8")


def _section(text):
    return text.split("## Administration on its own address", 1)[1].split("\n## ", 1)[0]


def _admin_commands(text):
    return [ln.split("#", 1)[0].split() for ln in text.splitlines() if ln.startswith("python dockvault.py admin ")]


def test_the_readme_section_is_linked_from_deployment_modes_and_everyday_commands():
    text = _readme()
    assert text.count("\n## Administration on its own address\n") == 1
    link = "[Administration on its own address](#administration-on-its-own-address)"
    modes = text.split("## Deployment modes: combined vs split", 1)[1].split("\n## ", 1)[0]
    everyday = text.split("## Everyday commands", 1)[1].split("\n### ", 1)[0]
    assert link in modes and link in everyday
    assert _admin_commands(everyday), "Everyday commands lists the administration's commands"


def _named(commands):
    return {a.admin_action + (" " + a.admin_what if a.admin_what else "")
            for a in (dv.build_parser().parse_args(argv[2:]) for argv in commands)}


def test_the_readmes_commands_are_ones_the_tool_takes(tmp_path, monkeypatch):
    """Every `python dockvault.py admin ...` line of the README parses, and runs past the tool's own checks to the
    host command with the arguments it names; and the section itself names every action."""
    commands = _admin_commands(_readme())
    assert len(commands) >= 8
    for argv in commands:
        args = dv.build_parser().parse_args(argv[2:])
        assert args.command == "admin"
        app, tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {
            "admin-surface start": _running(30), "admin-surface status": _running(30), "admin-surface stop": OFF,
            "admin-access": ACCESS, "clear-admin-access": dict(ACCESS, cleared=["networks"]),
            "admin-account make": _made(), "admin-account list": LISTING, "admin-account remove": _removed()})
        monkeypatch.setattr("builtins.input", lambda prompt="": "clear-admin-access")
        app.admin(args)
        assert tool.calls, argv
        if args.admin_action == "start":
            assert tool.calls[0] == ["admin-surface", "start", "--minutes", args.minutes]
        if args.admin_action == "account":
            assert tool.calls[-1][:2] == ["admin-account", args.admin_what or "make"]
    assert _named(_admin_commands(_section(_readme()))) == {"start", "stop", "status", "access", "access clear",
                                                             "account", "account list", "account remove"}


def test_the_readme_section_says_what_an_operator_needs():
    section = " ".join(_section(_readme()).split())
    for words in ("ADMIN_SURFACE=on_demand", "ADMIN_ALLOWED_NETWORKS=gateway", "ADMIN_HOST_PORT",
                  "ADMIN_ON_DEMAND_MAX_MINUTES", "ADMIN_SURFACE_URL", "deploy/docker-compose.admin-on-demand.yml",
                  "ssh -L 8001:127.0.0.1:8001 you@<ssh-address>", "127.0.0.1 vault.example.com",
                  "https://vault.example.com:8001", "Never accept either warning", "Host check compares a name without "
                  "its port", "auditors whose right is in force",
                  "an auditor whose right is suspended, before its end, who may confirm it again", "A passkey works only at the address it was made "
                  "at", "a run never survives a restart", "operator@host", "clear-admin-access",
                  "the split layout cannot",
                  # going back to combined
                  "Take `gateway` out of `ADMIN_ALLOWED_NETWORKS` then too, or put your own list back",
                  # a list without the gateway
                  "names neither `gateway` nor the gateway's address refuses every connection through that publish",
                  "add `gateway` to the list to let them in",
                  # restart, start, and the ports the container publishes already
                  "`restart` and `start` refuse before they take anything down",
                  "It cannot be the web port or SFTP's (`WEB_HOST_PORT`, `SFTP_HOST_PORT`)",
                  "when a name is set on more than one line, the last one counts",
                  # the certificate
                  "The administration uses the web address's certificate",
                  "setup's self-signed certificate once you have added `certs/cert.pem` to that computer's trust store",
                  "with a self-signed certificate it does not trust yet, it warns here as it does at the web address",
                  # the tunnel's own address
                  "Use the server's SSH address there", "so a tunnel opened again to that name would go nowhere",
                  # the sign-in there
                  "with your password and a code from your authenticator app, or a recovery code, whatever the "
                  "sign-in settings ask at the web address", "An account with no authenticator app sets one up at that "
                  "sign-in", "Put three kinds of account right at the web address first: one whose only second factor "
                  "is a passkey (add an authenticator app), one with no password of its own, and one whose role must "
                  "hold a passkey and whose time to make it is over",
                  "a container recreated without the second file does not publish the port, and `admin status` says "
                  "so",
                  # a temporary administrator for one run
                  "shows the account's one-time link on this terminal only: never in its output, which a log may keep, "
                  "and never in a file", "Open it once, within 15 minutes and before the run ends",
                  "Anyone who has the link before you can use it",
                  "Type its name in the sign-in field even where people sign in by email address and the field says "
                  '"Email"', "`admin account remove` with no name removes only those left over from earlier runs, "
                  "never one of the running administration", "`admin account remove --username NAME` removes that "
                  "one, of this run too, once you type its name again", "add `--link-taken`",
                  "While a temporary administrator is active or holds the administrator role, a release before "
                  "0.39.1 refuses to start and `dockvault.py update` refuses to go back",
                  # what it may do, and what can stand after it, with who undoes each
                  "It may not make itself or anyone else an administrator or an auditor, change anyone's role, auditor "
                  "right or what people may do, or reach the sign-in or standing of an account the administration "
                  "admits",
                  "it may not change the sign-in providers, the accounts linked to them or the administrator requests "
                  "they raise",
                  "it asks for nothing that waits past its run (a change that deletes records sooner, an erase, a "
                  "removal of the values kept under earlier recording levels)",
                  "it may not place a legal hold or mark a detection expected, which stand past its run",
                  "A step it may not take is refused with a sentence that says who can take it: an administrator with "
                  "an account of their own, the person themselves (under Your account), or you on the host",
                  "it leaves behind no credential of its own that signs in", "**What can stand after it.**",
                  "but a password it chose signs in until the person changes it: an account it made, or a "
                  "person's password it reset",
                  "Any administrator can revoke it", "Any administrator can raise them again",
                  "Clear them on the host with `python dockvault.py admin access clear`",
                  "the sign-in policy (Settings, Accounts & Access, Sign in with) and the passkey settings "
                  "(Settings, Sign-in methods), which apply at once",
                  "Any administrator can change them back",
                  "(under the personal profile, `DEPLOYMENT_PROFILE=personal`, invitations are off)",
                  "accounts it made, and passwords it reset: a password it chose signs in until the person changes "
                  "it", "Any administrator can deactivate the account", "A password it reset is that account's change "
                  "for 14 days: a second one waits for another administrator's approval, or you make it on the host "
                  "(`python dockvault.py accounts`)",
                  "A reset link it gave out stops working once the temporary administrator is switched off",
                  "security alerts it resolved", "any administrator can check them there",
                  "value from before a rotation is still looked for in the 90 days after it", "the decoy is looked for at four "
                  "values at most", "step-up requirements it lowered", "client tasks it started, or whose wait for "
                  "the person's yes it ended", "Any administrator can cancel those not finished",
                  # the limits
                  "refuse that account to everyone who comes through the same gateway",
                  "stays active until a sweep switches it off (one runs every 300 seconds)",
                  # where it runs on Windows
                  "or with no terminal to show the link on (on Windows, run it from PowerShell, cmd or Windows "
                  "Terminal)"):
        assert words in section, words
    assert "you@vault.example.com" not in section
    # Its own credentials are what it leaves none of: the accounts it made are listed instead.
    assert "leaves behind no credential that signs in" not in section
    # A password it reset signs in after it as one it chose for an account it made does, so neither is the only one.
    assert "but an account it made signs in with the password it chose" not in section
    # The sign-in policy is on Accounts & Access, not with the passkey settings on Sign-in methods.
    assert "the sign-in policy and the passkey settings (Settings, Sign-in methods)" not in section
    # The profile by the name the .env takes.
    assert "deployment of personal" not in section
    # A value from before a rotation is looked for at most this long, and the decoy at most at this many values.
    from app.core import tripwire_canary, tripwire_decoys
    assert tripwire_canary.GRACE_SECONDS == 90 * 24 * 3600 and tripwire_decoys.MAX_ARMED == 4
    # What stops going back is the condition the vault checks (an account active or with the administrator role), not
    # whether it can sign in: one switched off still holds the role.
    assert "While one of them can still sign in" not in section
    # The compose command a self-hoster runs by hand names both files, and is written inside a sentence (the
    # profile-transition commands are the only compose lines of that part of the README).
    assert ("`docker compose -f docker-compose.secure.yml -f deploy/docker-compose.admin-on-demand.yml up -d`"
            in section)
    # Nothing in it tells the operator to click through a warning.
    assert "accept the warning" not in section.lower() and "proceed anyway" not in section.lower()


# --- .env read as Compose reads it ---------------------------------------------------------------------------------

@pytest.mark.parametrize("lines, on_demand", [(("on_demand", "combined"), False), (("combined", "on_demand"), True),
                                              (("on_demand", "on_demand"), True), (("combined", "combined"), False)])
def test_a_name_set_twice_counts_as_its_last_line_as_compose_reads_it(tmp_path, lines, on_demand):
    """Compose interpolates the compose files with the last line of a name, and gives the container the same .env:
    the publish follows what the vault runs, never the first line."""
    tool = _tool_at(tmp_path, "".join("ADMIN_SURFACE=%s\n" % value for value in lines))
    named = ON_DEMAND_FILE.name in " ".join(tool._dc("up"))
    assert named is on_demand
    assert dv.admin_on_demand(tool._admin_env()) is on_demand


def test_the_ports_set_twice_count_as_their_last_lines(tmp_path, monkeypatch, capsys):
    env = ON_DEMAND_ENV + "ADMIN_API_PORT=8101\nADMIN_HOST_PORT=9443\nADMIN_API_PORT=8102\nADMIN_HOST_PORT=9555\n"
    app, _tool, _ = _app(tmp_path, monkeypatch, env, {"admin-surface status": _running(10, port=8102)})
    assert dv.admin_host_port(app._admin_env()) == 9555
    app.admin(_admin("status"))
    out = capsys.readouterr().out
    assert "ssh -L 9555:127.0.0.1:9555" in out and "9443" not in out and "listens on port" not in out


def test_status_says_when_admin_surface_is_set_on_more_than_one_line(tmp_path, monkeypatch):
    printed = []
    app = _tool_at(tmp_path, ON_DEMAND_ENV + "ADMIN_SURFACE=combined\n")
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    monkeypatch.setattr(app, "_print_sign_in_lines", lambda env: None)
    monkeypatch.setattr("builtins.print", lambda *a, **k: printed.append(" ".join(str(x) for x in a)))
    monkeypatch.setattr(app, "_run_dc", lambda *a, **k: type("R", (), {"stdout": ""})())
    app._print_status("combined")
    assert ("  Administration: ADMIN_SURFACE is set on 2 lines of .env: Docker Compose and the vault take the last "
            "(combined), and so does this tool. Keep one line.") in printed
    assert not [p for p in printed if "on demand only" in p]
    assert dv.admin_surface_lines_note("ADMIN_SURFACE=combined\n# ADMIN_SURFACE=on_demand\n") is None


# --- a .env that is not UTF-8 text -----------------------------------------------------------------------------------

NOT_UTF8 = b"BRAND_NAME=Caf\xe9\n"


@pytest.mark.parametrize("surface, named", [(b"combined", False), (b"on_demand", True), (b"", False)])
def test_compose_commands_run_as_before_on_a_env_that_is_not_utf8(tmp_path, surface, named):
    tool = _tool_at(tmp_path)
    (tmp_path / ".env").write_bytes(NOT_UTF8 + (b"ADMIN_SURFACE=" + surface + b"\n" if surface else b""))
    command = tool._dc("down")
    assert (ON_DEMAND_FILE.name in " ".join(command)) is named
    if not named:
        assert command == _plain_command(tmp_path, "down")


def test_a_env_that_is_not_utf8_is_refused_in_words_never_a_traceback(tmp_path, monkeypatch, capsys):
    (tmp_path / ".env").write_bytes(NOT_UTF8)
    tool = _tool_at(tmp_path)
    with pytest.raises(dv.EnvNotReadable) as refused:
        tool._load_env()
    assert str(refused.value) == dv.ENV_NOT_UTF8 % 14
    assert isinstance(refused.value, ValueError)
    monkeypatch.setattr(dv.DockVault.__init__, "__defaults__", (str(tmp_path),))
    assert dv.main(["status"]) == 2
    out = capsys.readouterr().out
    assert "ERROR: .env is not UTF-8 text (the byte at offset 14 does not decode" in out and "Traceback" not in out


# --- going back to combined, and on demand without the gateway ------------------------------------------------------

@pytest.mark.parametrize("env, warned", [
    ({"ADMIN_ALLOWED_NETWORKS": "gateway"}, True),
    ({"ADMIN_SURFACE": "combined", "ADMIN_ALLOWED_NETWORKS": "192.0.2.0/24, Gateway"}, True),
    ({"ADMIN_ALLOWED_NETWORKS": "gateway", "WEB_BIND": "0.0.0.0"}, True),
    ({"ADMIN_ALLOWED_NETWORKS": "gateway", "WEB_BIND": "127.0.0.1"}, False),
    ({"ADMIN_SURFACE": "on_demand", "ADMIN_ALLOWED_NETWORKS": "gateway"}, False),
    ({"ADMIN_ALLOWED_NETWORKS": "192.0.2.0/24"}, False), ({}, False)])
def test_status_warns_of_the_gateway_left_on_a_combined_deployment(env, warned):
    line = dv.admin_surface_status_line(env)
    said = bool(line) and dv.ADMIN_GATEWAY_ON_COMBINED in line[0]
    assert said is warned
    if warned:
        assert line[1] == "yellow" and line[0].startswith("served at the web address; only from ")


def test_setup_choosing_combined_with_the_gateway_warns_and_keeps_the_list(tmp_path, capsys):
    env = _env(_setup(tmp_path, "--admin-allowed-networks", "gateway"))
    assert env["ADMIN_ALLOWED_NETWORKS"] == "gateway"
    assert "Note: %s." % dv.ADMIN_GATEWAY_ON_COMBINED in capsys.readouterr().out
    _setup(tmp_path, "--admin-surface", "on_demand")
    assert dv.ADMIN_GATEWAY_ON_COMBINED not in capsys.readouterr().out


def test_the_way_back_to_combined_is_written_down_where_an_operator_looks():
    for text in (" ".join(_section(_readme()).split()), " ".join(ON_DEMAND_FILE.read_text(encoding="utf-8").split()),
                 " ".join((ROOT / ".env.example").read_text(encoding="utf-8").split())):
        flat = text.replace("`", "").replace("# ", "")
        assert "ake gateway out of ADMIN_ALLOWED_NETWORKS" in flat, text[:80]
        assert "put your own list back" in flat


@pytest.mark.parametrize("networks, gateways, said", [
    ("192.0.2.0/24", [GATEWAY], "ADMIN_ALLOWED_NETWORKS (192.0.2.0/24) names neither gateway"),
    ("192.0.2.0/24,10.0.0.5", [GATEWAY], "ADMIN_ALLOWED_NETWORKS (192.0.2.0/24, 10.0.0.5) names neither gateway"),
    ("10.0.0.5", [], "(unless 10.0.0.5 is the container's gateway: Docker could not be asked)"),
    ("gateway", [], None), ("192.0.2.0/24,GATEWAY", [], None), (GATEWAY, [GATEWAY], None),
    ("192.0.2.0/24," + GATEWAY, [GATEWAY], None), ("", [GATEWAY], None)])
def test_on_demand_a_list_without_the_gateway_is_said_never_rewritten(networks, gateways, said):
    found = dv.admin_gateway_missing({"ADMIN_SURFACE": "on_demand", "ADMIN_ALLOWED_NETWORKS": networks}, gateways)
    assert (found is None) if said is None else (said in found)
    if said:
        assert ("so the administration refuses every connection through its loopback publish (an SSH tunnel, a "
                "browser on this server): they all arrive from that gateway. Add gateway to the list to let them in"
                ) in found
    assert dv.admin_gateway_missing({"ADMIN_ALLOWED_NETWORKS": networks}, gateways) is None      # combined


def test_the_gateways_are_asked_only_when_the_answer_depends_on_them():
    asked = []
    env = {"ADMIN_SURFACE": "on_demand", "ADMIN_ALLOWED_NETWORKS": "192.0.2.0/24"}
    assert dv.admin_gateway_missing(env, lambda: asked.append(1) or [GATEWAY])
    assert asked == []


def test_setup_status_and_admin_say_a_list_without_the_gateway_refuses_the_tunnel(tmp_path, monkeypatch, capsys):
    env = _env(_setup(tmp_path, "--admin-surface", "on_demand", "--admin-allowed-networks", "192.0.2.0/24"))
    assert env["ADMIN_ALLOWED_NETWORKS"] == "192.0.2.0/24"
    sentence = dv.ADMIN_NO_GATEWAY % "192.0.2.0/24"
    assert "Note: %s." % sentence in capsys.readouterr().out
    text = ON_DEMAND_ENV.replace("'gateway'", "'192.0.2.0/24'")
    for argv, answer in ((("status",), _running(20)), (("start", "--minutes", "20"), _running(20))):
        app, _tool, _ = _app(tmp_path, monkeypatch, text, {"admin-surface " + argv[0]: answer})
        app.admin(_admin(*argv))
        assert "  %s." % sentence in capsys.readouterr().out
    printed = []
    app = _tool_at(tmp_path, text)
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    monkeypatch.setattr(app, "_print_sign_in_lines", lambda env: None)
    monkeypatch.setattr("builtins.print", lambda *a, **k: printed.append(" ".join(str(x) for x in a)))
    monkeypatch.setattr(app, "_run_dc", lambda *a, **k: type("R", (), {"stdout": ""})())
    app._print_status("combined")
    assert "  Administration: %s." % sentence in printed


# --- the administration's port: taken, or the web port's ------------------------------------------------------------

def _restarting(tmp_path, monkeypatch, env_text, busy, ours=()):
    (tmp_path / "deploy").mkdir(exist_ok=True)
    shutil.copy(ON_DEMAND_FILE, tmp_path / "deploy" / ON_DEMAND_FILE.name)
    (tmp_path / ".env").write_text(env_text, encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    events = []
    monkeypatch.setattr(dv, "port_free", lambda port, host="0.0.0.0": (port, host) not in busy)
    monkeypatch.setattr(dv, "containers_publishing", lambda port, **k: ["vault"] if port in ours else ["other"])
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(tool, "_container_logs_readable", lambda: True)
    monkeypatch.setattr(tool, "_refuse_incomplete_restore", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_say_sign_in_address", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_refuse_older_build", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_build_checkout", lambda: events.append("build") or True)
    monkeypatch.setattr(tool, "_tear_down_containers", lambda: events.append("down") or True)
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: events.append("up") or True)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_print_status", lambda *a, **k: None)
    return tool, events


@pytest.mark.parametrize("command", ["restart", "start"])
def test_restart_and_start_refuse_before_anything_when_the_port_is_taken_by_another(tmp_path, monkeypatch, capsys,
                                                                                     command):
    tool, events = _restarting(tmp_path, monkeypatch, BASE_ENV + "ADMIN_SURFACE=on_demand\n",
                               busy={(8001, "127.0.0.1")})
    with pytest.raises(SystemExit) as stopped:
        getattr(tool, command)(argparse.Namespace(non_interactive=True))
    assert stopped.value.code == 1 and events == []
    assert (dv.ADMIN_PORT_TAKEN % 8001) in capsys.readouterr().out


def test_restart_goes_on_when_the_port_is_this_deployments_own(tmp_path, monkeypatch):
    tool, events = _restarting(tmp_path, monkeypatch, BASE_ENV + "ADMIN_SURFACE=on_demand\n",
                               busy={(8001, "127.0.0.1")}, ours=(8001,))
    tool.restart(argparse.Namespace(non_interactive=True))
    assert events == ["build", "down", "up"]


def test_a_combined_deployment_restarts_as_before_with_its_admin_port_taken(tmp_path, monkeypatch):
    tool, events = _restarting(tmp_path, monkeypatch, BASE_ENV, busy={(8001, "127.0.0.1"), (8001, "0.0.0.0")})
    tool.restart(argparse.Namespace(non_interactive=True))
    assert events == ["build", "down", "up"]


@pytest.mark.parametrize("flags", [("--admin-host-port", "443"), ("--admin-host-port", "2322"),
                                   ("--web-port", "8001"), ("--sftp-port", "8001"),
                                   ("--web-port", "9443", "--admin-host-port", "9443")])
def test_setup_refuses_the_web_or_sftp_port_for_the_administration(tmp_path, capsys, flags):
    with pytest.raises(SystemExit):
        _setup(tmp_path, "--admin-surface", "on_demand", *flags)
    assert "the vault container cannot publish one port twice" in capsys.readouterr().out
    _setup(tmp_path, "--admin-surface", "combined", "--web-port", "8001")          # not on demand: nothing published


@pytest.mark.parametrize("env, clash", [
    ({"ADMIN_SURFACE": "on_demand", "WEB_HOST_PORT": "8001"}, "is also WEB_HOST_PORT"),
    ({"ADMIN_SURFACE": "on_demand", "ADMIN_HOST_PORT": "443"}, "is also WEB_HOST_PORT"),
    ({"ADMIN_SURFACE": "on_demand", "ADMIN_HOST_PORT": "2322"}, "is also SFTP_HOST_PORT"),
    ({"ADMIN_SURFACE": "on_demand", "ADMIN_API_PORT": "2400", "SFTP_HOST_PORT": "2400"}, "is also SFTP_HOST_PORT"),
    ({"ADMIN_SURFACE": "on_demand", "ADMIN_HOST_PORT": "9443"}, None),
    ({"ADMIN_SURFACE": "combined", "WEB_HOST_PORT": "8001"}, None)])
def test_status_flags_the_web_or_sftp_port_for_the_administration(env, clash):
    problems = " ".join(dv.admin_surface_env_problems(env))
    assert (clash in problems) if clash else ("cannot publish one port twice" not in problems)
    if clash:
        line = dv.admin_surface_status_line(env)
        assert clash in line[0] and line[1] == "red"


def test_interactive_setup_asks_again_for_a_port_that_is_the_web_ports(tmp_path, monkeypatch, capsys):
    answers = iter([8001, 8002])

    def fake_ask(prompt, pal, default=None):
        return {"Public DNS name": "vault.example.com", "Choose 1/2": "2"}.get(
            next((k for k in ("Public DNS name", "Choose 1/2") if prompt.startswith(k)), ""), default or "")

    def fake_prompt(pal, label, default, ask_fn=None, free_fn=None):
        return 8001 if label.startswith("Web") else next(answers)

    monkeypatch.setattr(dv, "ask", fake_ask)
    monkeypatch.setattr(dv, "ask_secret", lambda *a, **k: "")
    monkeypatch.setattr(dv, "confirm", lambda prompt, pal, default=True: prompt.startswith("Serve the administration"))
    monkeypatch.setattr(dv, "prompt_free_port", fake_prompt)
    cfg = dv.DockVault(dv.Palette(False), root=str(tmp_path))._collect_setup_config(argparse.Namespace())
    assert cfg["admin_host_port"] == 8002 and cfg["web_host_port"] == 8001
    assert "is also WEB_HOST_PORT" in capsys.readouterr().out


# --- where the running container publishes it ------------------------------------------------------------------------

class _Run:
    def __init__(self, code=0, out="", err="", raises=None):
        self.code, self.out, self.err, self.raises, self.argv = code, out, err, raises, None

    def __call__(self, argv, **_kw):
        self.argv = argv
        if self.raises:
            raise self.raises
        return type("R", (), {"returncode": self.code, "stdout": self.out, "stderr": self.err})()


@pytest.mark.parametrize("run, found", [
    (_Run(out="127.0.0.1:8001\n"), [("127.0.0.1", 8001)]),
    (_Run(out="127.0.0.1:9443\n[::1]:9443\n"), [("127.0.0.1", 9443), ("::1", 9443)]),
    (_Run(code=1, err="Error: No public port '8001/tcp' published for vault\n"), []),
    (_Run(code=1, err="Error response from daemon: No such container: vault\n"), None),
    (_Run(raises=OSError("no docker")), None)])
def test_where_docker_publishes_a_port(run, found):
    assert PUBLISHED_PORTS("vault", 8001, run=run) == found
    assert run.argv == ["docker", "port", "vault", "8001/tcp"]


def test_the_tool_asks_docker_where_the_vault_container_publishes_it(monkeypatch):
    seen = []
    monkeypatch.setattr(dv, "published_ports", lambda container, inside: seen.append((container, inside)) or [])
    assert REAL_ADMIN_PUBLISHED(dv.DockVault(dv.Palette(False)), 8101) == [] and seen == [("vault", 8101)]


def test_status_never_claims_a_publish_the_running_container_does_not_have(tmp_path, monkeypatch, capsys):
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface status": _running(20)})
    monkeypatch.setattr(app, "_admin_published", lambda inside: [])
    app.admin(_admin("status"))
    out = capsys.readouterr().out
    assert "does not publish it on this server's loopback" in out and "python dockvault.py restart" in out
    assert "It is published on" not in out and "ssh -L" not in out
    monkeypatch.setattr(app, "_admin_published", lambda inside: None)
    app.admin(_admin("status"))
    out = capsys.readouterr().out
    assert ".env publishes it on this server's loopback only (127.0.0.1:8001); Docker could not be asked" in out
    assert "It is published on" not in out and "ssh -L 8001:127.0.0.1:8001" in out
    monkeypatch.setattr(app, "_admin_published", lambda inside: [("127.0.0.1", 9600)])
    app.admin(_admin("status"))
    out = capsys.readouterr().out
    assert "It is published on this server's loopback only (127.0.0.1:9600)" in out and "ssh -L 9600:" in out


def test_every_hand_run_compose_command_says_what_an_on_demand_deployment_adds():
    text = _readme()
    production = text.split("### Production without the script (advanced)", 1)[1].split("\n### ", 1)[0]
    layouts = text.split("To switch back to `combined`:", 1)[1].split("\n## ", 1)[0]
    upgrading = text.split("**From source:**", 1)[1].split("\n### ", 1)[0]
    for part, command in ((production, "up -d --build"), (layouts, "up --build -d --force-recreate --remove-orphans"),
                          (upgrading, "up -d")):
        flat = " ".join(part.split())
        assert "`docker compose -f docker-compose.secure.yml -f deploy/docker-compose.admin-on-demand.yml %s`" \
            % command in flat, part[:80]
        assert "ADMIN_SURFACE=on_demand" in flat
    header = SECURE_FILE.read_text(encoding="utf-8").split("services:", 1)[0]
    assert ("#   docker compose -f docker-compose.secure.yml -f deploy/docker-compose.admin-on-demand.yml up --build -d "
            "--force-recreate --remove-orphans") in header


# --- the certificate, the starting run, and passkeys -----------------------------------------------------------------

def test_the_reach_lines_say_which_certificate_and_what_a_self_signed_one_needs():
    trusted = "\n".join(dv.admin_reach_lines({"SERVER_NAME": "vault.example.com"}, 8001, self_signed=False))
    assert dv.ADMIN_CERTIFICATE % "vault.example.com" in trusted and dv.ADMIN_SELF_SIGNED not in trusted
    assert ("a browser that trusts that certificate (Let's Encrypt, your own authority, or setup's self-signed one "
            "once it is in that computer's trust store, as for the web address) trusts this address too") in trusted
    own = "\n".join(dv.admin_reach_lines({"SERVER_NAME": "vault.example.com"}, 8001, self_signed=True))
    assert dv.ADMIN_SELF_SIGNED in own
    assert "until certs/cert.pem is in that computer's trust store, its browser warns here as at the web address" in own


def test_status_says_so_when_the_certificate_is_self_signed(tmp_path, monkeypatch, capsys):
    app, _tool, _ = _app(tmp_path, monkeypatch, ON_DEMAND_ENV, {"admin-surface status": _running(20)})
    asked = []
    monkeypatch.setattr(dv, "cert_self_issued", lambda path, **k: asked.append(path) or True)
    app.admin(_admin("status"))
    assert dv.ADMIN_SELF_SIGNED in capsys.readouterr().out
    assert asked == [os.path.join(str(tmp_path), "certs", "cert.pem")]


@pytest.mark.parametrize("view, said", [
    ({"running": False, "starting": True, "stopping": False, "until": _until(30)}, "starting, to run until "),
    ({"running": False, "stopping": False, "until": _until(30)}, "starting, to run until "),      # an older image
    ({"running": False, "starting": False, "stopping": False, "until": None}, "off ")])
def test_status_says_starting_while_it_starts(view, said):
    text, _colour = dv.admin_status_line({"ok": True, "surface": "user", "admin_surface": view})
    assert text.startswith(said)
    assert ("admin start" in text) is (said == "off ")


def test_the_sign_in_advice_says_a_code_is_always_asked_and_set_up_there():
    """At the administration a code from an authenticator app (or a recovery code) is asked after the password
    whatever the sign-in settings say; an account with none sets one up at that sign-in; a passkey is not taken
    there."""
    lines = dv.admin_reach_lines({"SERVER_NAME": "vault.example.com"}, 8001)
    assert lines[-1] == dv.ADMIN_SIGN_IN_ADVICE == (
        "Sign in there with your password and a code from your authenticator app (or a recovery code). An account "
        "with none sets one up at that sign-in. A passkey works only at the web address, so an account whose only "
        "second factor is a passkey adds an authenticator app there first.")
