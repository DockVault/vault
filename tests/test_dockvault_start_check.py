"""Before setup, start, restart or update recreate the running deployment, the image about to start is asked whether it
starts on the environment Compose would give it (python -m app.core.start_check, in a throwaway container): an .env
line the vault refuses (DEPLOYMENT_PROFILE=personal beside RUN_SFTP=1, an ADMIN_SURFACE it does not take) is named,
and nothing is stopped, built over or recreated. Offline: Docker is a stand-in, and the throwaway container's answer is
the app's own start_check, run in this process on the environment the tool hands to `docker run`."""
import argparse
import contextlib
import importlib.util
import json
import os
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("dockvault_start_check_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

PERSONAL_WITH_SFTP = ("ADMIN_SURFACE=on_demand", "ADMIN_ALLOWED_NETWORKS=gateway", "DEPLOYMENT_PROFILE=personal")
REFUSED = "DEPLOYMENT_PROFILE=personal turns SFTP off, and .env sets RUN_SFTP=1: remove the line"


@pytest.fixture(autouse=True)
def _a_process_on_a_network(monkeypatch):
    """The throwaway container, like the vault's own, has a default route: the container's gateway reads as one."""
    import ipaddress
    from app.core import admin_access
    monkeypatch.setattr(admin_access, "_gateways", lambda: (ipaddress.ip_address("172.17.0.1"),))


class _Proc:
    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


@contextlib.contextmanager
def _only_environment(values):
    """os.environ holding ``values`` alone, as the throwaway container's process has it."""
    saved = dict(os.environ)
    os.environ.clear()
    os.environ.update(values)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


def _answer_of_the_image(argv, env):
    """What `docker run ... <image> -m app.core.start_check` prints: the app's own check, on exactly the names the
    tool passed with -e, their values from the environment it gave `docker run`."""
    names = [argv[i + 1] for i, word in enumerate(argv) if word == "-e"]
    component = argv[argv.index("--component") + 1]
    from app.core import start_check
    with _only_environment({name: env[name] for name in names}):
        found = start_check.refusals(component)
    return json.dumps({"ok": True, "refusals": [{"code": c, "message": m} for c, m in found]})


def _services(root, env):
    """`docker compose config --format json` for the deployment at ``root``: the app services the .env's profile
    starts, each with the image (the process environment's DOCKVAULT_IMAGE first, as Compose reads it) and .env's
    lines as its environment."""
    lines = dv.parse_env((Path(root) / ".env").read_text(encoding="utf-8"))
    image = (env or {}).get("DOCKVAULT_IMAGE") or lines.get("DOCKVAULT_IMAGE") or dv.LOCAL_IMAGE
    names = ("vault-api", "vault-sftp") if lines.get("COMPOSE_PROFILES") == "split" else ("vault",)
    return json.dumps({"services": {name: {"image": image, "environment": dict(lines)} for name in names}})


def _docker(root, calls, asked):
    """subprocess.run as a host with Docker answers it: compose config lists the services, the throwaway container
    answers with the app's check (each one noted in ``asked``), everything else succeeds. Every command is noted."""
    def run(cmd, **k):
        calls.append(list(cmd))
        if cmd[:2] == ["docker", "compose"] and "config" in cmd:
            return _Proc(0, _services(root, k.get("env")))
        if cmd[:2] == ["docker", "run"] and "app.core.start_check" in cmd:
            asked.append(cmd[cmd.index("app.core.start_check") - 2])           # the image asked
            return _Proc(0, _answer_of_the_image(cmd, k["env"]))
        if cmd[:3] == ["docker", "image", "inspect"]:
            return _Proc(0, "sha256:abc\n")
        return _Proc(0, "")
    return run


def _write_env(root, *extra, image=None, split=False):
    cfg = {"server_name": "localhost", "encryption_key": dv.gen_fernet_key(), "jwt_secret_key": dv.gen_hex(32),
           "vault_db_password": dv.gen_hex(16), "redis_password": dv.gen_hex(24), "admin_username": "admin",
           "admin_email": "a@example.com", "admin_password": "Strong-Pass-1234",
           "compose_profiles": "split" if split else "combined", "run_sftp": not split}
    if image:
        cfg["dockvault_image"] = image
    text = "\n".join(dv.build_env_lines(cfg)) + "\n" + "".join(line + "\n" for line in extra)
    (Path(root) / ".env").write_text(text, encoding="utf-8", newline="")
    assert ("RUN_SFTP=1" in text.splitlines()) is not split and ("COMPOSE_PROFILES=split" in text) is split
    return text


def _tool(tmp_path, monkeypatch, *extra, image=None, split=False):
    _write_env(tmp_path, *extra, image=image, split=split)
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    calls, asked = [], []
    monkeypatch.setattr(dv.subprocess, "run", _docker(str(tmp_path), calls, asked))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "port_free", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_print_status", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_passkey_addresses", lambda: None)
    monkeypatch.setattr(tool, "_running_version", lambda *a, **k: (None, "nothing runs"))
    return tool, calls, asked


def _compose(calls, verb):
    return [c for c in calls if c[:2] == ["docker", "compose"] and verb in c]


def _said(capsys):
    return " ".join(capsys.readouterr().out.split())


# --------------------------------------------------------------------------- the throwaway container's command


def test_the_image_is_asked_with_the_names_on_its_command_line_and_no_value_and_no_secret():
    seen = {}

    def run(argv, **k):
        seen["argv"], seen["env"] = argv, k["env"]
        return _Proc(0, '{"ok": true, "refusals": [{"code": "x", "message": "RUN_SFTP=1 is refused"}]}\n')

    environment = {"RUN_SFTP": "1", "DEPLOYMENT_PROFILE": "personal", "ENCRYPTION_KEY": "k" * 44,
                   "JWT_SECRET_KEY": "j" * 64, "DATABASE_URL": "postgresql://u:p@db/x", "REDIS_PASSWORD": "r" * 24,
                   "LOG_TOKEN_PEPPER": "p" * 64, "ADMIN_PASSWORD": "Strong-Pass-1234", "UNSET": None}
    assert dv.image_start_refusals("img:1", environment, "API", run=run) == ["RUN_SFTP=1 is refused"]
    argv = seen["argv"]
    assert argv[:2] == ["docker", "run"] and "--rm" in argv and "-v" not in argv and "--volume" not in argv
    assert argv[argv.index("--user") + 1] == str(dv.APP_UID) and argv[argv.index("--entrypoint") + 1] == "python"
    assert argv[-5:] == ["img:1", "-m", "app.core.start_check", "--component", "API"]
    passed = [argv[i + 1] for i, word in enumerate(argv) if word == "-e"]
    assert passed == ["DEPLOYMENT_PROFILE", "RUN_SFTP"], passed
    assert not [word for word in argv if "=" in word or "personal" in word], argv
    assert seen["env"]["RUN_SFTP"] == "1" and seen["env"]["DEPLOYMENT_PROFILE"] == "personal"


@pytest.mark.parametrize("answer", [_Proc(1, "", "/usr/local/bin/python: No module named app.core.start_check"),
                                    _Proc(0, "not a line of json\n"), _Proc(0, '{"ok": false}\n'),
                                    OSError("no docker")])
def test_an_image_that_cannot_be_asked_answers_none(answer):
    def run(argv, **k):
        if isinstance(answer, Exception):
            raise answer
        return answer
    assert dv.image_start_refusals("img:1", {"RUN_SFTP": "1"}, "API", run=run) is None
    assert dv.image_start_refusals("", {"RUN_SFTP": "1"}, "API", run=run) is None


# --------------------------------------------------------------------------- each command refuses before it acts


def test_start_refuses_what_the_vault_refuses_before_anything_is_built_or_recreated(tmp_path, monkeypatch, capsys):
    tool, calls, asked = _tool(tmp_path, monkeypatch, *PERSONAL_WITH_SFTP, image="ghcr.io/dockvault/vault:v0.36.1")
    before = (tmp_path / ".env").read_bytes()
    with pytest.raises(SystemExit) as exc:
        tool.start()
    said = _said(capsys)
    assert exc.value.code == 1 and REFUSED in said and "Nothing was recreated" in said, said
    assert "built but not started" not in said, said             # a release image: nothing was built
    assert asked == ["ghcr.io/dockvault/vault:v0.36.1"]
    assert not _compose(calls, "up") and not _compose(calls, "down") and not _compose(calls, "rm"), calls
    assert (tmp_path / ".env").read_bytes() == before


BUILT_NOT_STARTED = ("The new image is built but not started: the running containers keep the image they run. A "
                     "`docker compose up` would meet the same refusal until the .env line named above is fixed.")


@pytest.mark.parametrize("command", ["start", "restart"])
def test_a_refusal_after_a_source_build_says_the_new_image_is_built_and_not_started(tmp_path, monkeypatch, capsys,
                                                                                     command):
    tool, calls, asked = _tool(tmp_path, monkeypatch, *PERSONAL_WITH_SFTP)
    monkeypatch.setattr(tool, "_refuse_older_build", lambda *a, **k: None)
    with pytest.raises(SystemExit) as exc:
        if command == "start":
            tool.start()
        else:
            tool.restart(argparse.Namespace(non_interactive=True))
    said = _said(capsys)
    assert exc.value.code == 1 and REFUSED in said and BUILT_NOT_STARTED in said, said
    assert asked == [dv.LOCAL_IMAGE] and _compose(calls, "build"), calls
    assert not _compose(calls, "up") and not _compose(calls, "down") and not _compose(calls, "rm"), calls


def test_start_asks_the_checkout_it_builds_and_then_starts_it(tmp_path, monkeypatch):
    tool, calls, asked = _tool(tmp_path, monkeypatch)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_refuse_older_build", lambda *a, **k: None)
    tool.start()
    builds, ups = _compose(calls, "build"), _compose(calls, "up")
    runs = [i for i, c in enumerate(calls) if c[:2] == ["docker", "run"]]
    assert asked == [dv.LOCAL_IMAGE] and builds and ups and runs
    assert calls.index(builds[0]) < runs[0] < calls.index(ups[0]), calls


def test_restart_refuses_before_it_takes_the_deployment_down(tmp_path, monkeypatch, capsys):
    tool, calls, asked = _tool(tmp_path, monkeypatch, *PERSONAL_WITH_SFTP, image="ghcr.io/dockvault/vault:v0.36.1")
    with pytest.raises(SystemExit) as exc:
        tool.restart(argparse.Namespace(non_interactive=True))
    said = _said(capsys)
    assert exc.value.code == 1 and REFUSED in said and "Nothing was taken down" in said, said
    assert not _compose(calls, "down") and not _compose(calls, "up") and not _compose(calls, "stop"), calls


def test_restart_asks_once_and_then_takes_down_and_starts(tmp_path, monkeypatch):
    tool, calls, asked = _tool(tmp_path, monkeypatch, image="ghcr.io/dockvault/vault:v0.36.1")
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    tool.restart(argparse.Namespace(non_interactive=True))
    runs = [i for i, c in enumerate(calls) if c[:2] == ["docker", "run"]]
    downs, ups = _compose(calls, "down"), _compose(calls, "up")
    assert len(asked) == 1 and downs and ups and runs[0] < calls.index(downs[0]) < calls.index(ups[0]), calls


def test_a_split_deployment_asks_the_sftp_service_as_the_sftp_process(tmp_path, monkeypatch, capsys):
    tool, calls, asked = _tool(tmp_path, monkeypatch, *PERSONAL_WITH_SFTP, image="ghcr.io/dockvault/vault:v0.36.1",
                               split=True)
    with pytest.raises(SystemExit):
        tool.start()
    said = _said(capsys)
    components = [c[c.index("--component") + 1] for c in calls if c[:2] == ["docker", "run"]]
    assert components == ["API", "SFTP"], components
    assert "DEPLOYMENT_PROFILE=personal offers no SFTP, so the SFTP server does not start here" in said, said
    assert not _compose(calls, "up")


def _setup_over_the_running_deployment(tool, monkeypatch):
    monkeypatch.setattr(dv, "_cert_pair_present", lambda *a, **k: True)
    monkeypatch.setattr(dv, "refresh_renewal_hook", lambda *a, **k: (None, ""))
    monkeypatch.setattr(dv, "apply_cert_owner", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "cert_readable_by_app_uid", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_guard_db_secret", lambda env, **k: True)
    monkeypatch.setattr(tool, "_note_host_log_driver", lambda: None)
    monkeypatch.setattr(tool, "_resolve_rerun_image_source", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_strip_spent_admin_password", lambda *a, **k: None)


def test_a_setup_rerun_refuses_and_leaves_the_running_deployment_running(tmp_path, monkeypatch, capsys):
    tool, calls, asked = _tool(tmp_path, monkeypatch, *PERSONAL_WITH_SFTP)
    _setup_over_the_running_deployment(tool, monkeypatch)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: pytest.fail("the health wait was reached"))
    with pytest.raises(SystemExit) as exc:
        tool.setup(argparse.Namespace(no_start=False, non_interactive=True))
    said = _said(capsys)
    assert exc.value.code == 1 and REFUSED in said and "Nothing was recreated" in said, said
    assert asked == [dv.LOCAL_IMAGE]
    assert not _compose(calls, "up") and not _compose(calls, "down") and not _compose(calls, "rm"), calls
    assert "DEPLOYMENT_PROFILE=personal" in (tmp_path / ".env").read_text(encoding="utf-8").splitlines()


def test_a_setup_whose_vault_does_not_report_healthy_exits_non_zero(tmp_path, monkeypatch, capsys):
    tool, calls, asked = _tool(tmp_path, monkeypatch)
    _setup_over_the_running_deployment(tool, monkeypatch)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: False)
    monkeypatch.setattr(tool, "_tail_logs", lambda *a, **k: True)
    with pytest.raises(SystemExit) as exc:
        tool.setup(argparse.Namespace(no_start=False, non_interactive=True))
    assert exc.value.code == 1 and "did NOT report healthy" in _said(capsys)
    assert _compose(calls, "up"), "it started, and only then found the vault unhealthy"


def test_update_refuses_the_pulled_release_before_env_names_it(tmp_path, monkeypatch, capsys):
    (tmp_path / "VERSION").write_text("0.1.0\n", encoding="utf-8", newline="")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "upgrade-matrix.json").write_text(json.dumps({
        "schema_version": 1, "about": "test", "kinds": {"direct": "a"},
        "versions": {"0.1.0": {"released": "2026-01-01", "notes": "a"},
                     "0.2.0": {"released": "2026-01-02", "notes": "b"}},
        "edges": [{"from": "0.1.0", "to": "0.2.0", "kind": "direct", "reversible": True,
                   "requires_backup": False}]}), encoding="utf-8", newline="")
    tool, calls, asked = _tool(tmp_path, monkeypatch, *PERSONAL_WITH_SFTP, image="ghcr.io/dockvault/vault:v0.1.0")
    before = (tmp_path / ".env").read_bytes()
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _p: True)
    monkeypatch.setattr(dv, "fetch_release_tags", lambda *a, **k: [])
    monkeypatch.setattr(dv, "fetch_main_lifecycle_matrix", lambda *a, **k: None)
    monkeypatch.setattr(dv, "fetch_upgrade_matrix", lambda tag, root=None, opener=None: (
        (json.loads((Path(root) / "docs" / "upgrade-matrix.json").read_text(encoding="utf-8")), "the test matrix")
        if root else (None, "no upgrade matrix could be read")))
    monkeypatch.setattr(tool, "_running_version", lambda *a, **k: ("0.1.0", "the running container"))
    monkeypatch.setattr(tool, "_do_backup", lambda env, args: None)
    recreated = []
    monkeypatch.setattr(tool, "_recreate_stack", lambda build: recreated.append(build) or True)
    with pytest.raises(SystemExit) as exc:
        tool.update(argparse.Namespace(tag="v0.2.0", source=False, yes=True, non_interactive=True, dry_run=False,
                                       backup_verified=False))
    said = _said(capsys)
    assert exc.value.code == 1 and REFUSED in said and "Nothing was changed" in said, said
    assert _compose(calls, "pull") and asked == ["ghcr.io/dockvault/vault:v0.2.0"], (calls, asked)
    assert recreated == [] and (tmp_path / ".env").read_bytes() == before


def test_an_image_from_before_the_check_is_started_as_before(tmp_path, monkeypatch, capsys):
    tool, calls, asked = _tool(tmp_path, monkeypatch, image="ghcr.io/dockvault/vault:v0.36.1")
    real = dv.subprocess.run

    def run(cmd, **k):
        if cmd[:2] == ["docker", "run"]:
            calls.append(list(cmd))
            return _Proc(1, "", "/usr/local/bin/python: No module named app.core.start_check")
        return real(cmd, **k)
    monkeypatch.setattr(dv.subprocess, "run", run)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    tool.start()
    assert _compose(calls, "up") and "Could not ask ghcr.io/dockvault/vault:v0.36.1" in _said(capsys)


# --------------------------------------------------------------------------- the check is the start's own


def _start_settings(values):
    """What the start refuses on ``values`` (with good secrets beside them): its first refusal's (code, message), or
    None; and what start_check answers on the same environment."""
    from app.core import start_check
    from app.core.config import RuntimeBootstrapError, Settings, _validate_runtime_settings
    secrets = {"DATABASE_URL": "postgresql://u:p@db/x", "ENCRYPTION_KEY": dv.gen_fernet_key(),
               "JWT_SECRET_KEY": dv.gen_hex(32)}
    with _only_environment({**secrets, **values}):
        try:
            _validate_runtime_settings(Settings())
            started = None
        except RuntimeBootstrapError as exc:
            started = (exc.code, exc.safe_message)
    with _only_environment(values):
        asked = start_check.refusals("API")
    return started, asked


@pytest.mark.parametrize("values", [
    {},
    {"DEPLOYMENT_PROFILE": "personal"},
    {"DEPLOYMENT_PROFILE": "personal", "ADMIN_SURFACE": "on_demand"},
    {"DEPLOYMENT_PROFILE": "personal", "ADMIN_SURFACE": "on_demand", "RUN_SFTP": "1"},
    {"DEPLOYMENT_PROFILE": "personal", "ADMIN_SURFACE": "on_demand", "RUN_SFTP": ""},
    {"DEPLOYMENT_PROFILE": "personal", "ADMIN_SURFACE": "on_demand", "BRAND_ENABLE_SIGNUP": "true"},
    {"DEPLOYMENT_PROFILE": "personal", "ADMIN_SURFACE": "on_demand", "DIRECTORY_DISCOVERY": "anyone"},
    {"DEPLOYMENT_PROFILE": "team"},
    {"ADMIN_SURFACE": "separate"},
    {"ADMIN_SURFACE": "on_demand", "ADMIN_API_PORT": "8000", "API_PORT": "8000"},
    {"ADMIN_SURFACE": "on_demand", "ADMIN_ON_DEMAND_MAX_MINUTES": "0"},
    {"ADMIN_ALLOWED_NETWORKS": "not-a-network"},
    {"AUDIT_MAX_IP": "everything"},
    {"ALLOWED_HOSTS": "https://"},
])
def test_start_check_answers_what_the_start_refuses_in_its_words(values):
    started, asked = _start_settings(values)
    if started is None:
        assert asked == [], (values, asked)
    else:
        assert asked and asked[0] == started, (values, started, asked)


def test_start_check_names_a_setting_that_cannot_be_read():
    from app.core import start_check
    with _only_environment({"ADMIN_API_PORT": "eighty"}):
        assert start_check.refusals("API") == [
            ("settings-invalid", "One or more runtime settings have an invalid value: ADMIN_API_PORT")]
