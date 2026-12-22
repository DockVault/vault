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


def _docker(root, calls, asked, running=True):
    """subprocess.run as a host with Docker answers it: compose config lists the services, compose ps lists the app
    service as running when ``running``, the throwaway container answers with the app's check (each one noted in
    ``asked``), everything else succeeds. Every command is noted."""
    def run(cmd, **k):
        calls.append(list(cmd))
        if cmd[:2] == ["docker", "compose"] and "config" in cmd:
            return _Proc(0, _services(root, k.get("env")))
        if cmd[:2] == ["docker", "compose"] and "ps" in cmd and "--services" in cmd:
            lines = dv.parse_env((Path(root) / ".env").read_text(encoding="utf-8"))
            names = ("vault-api", "vault-sftp") if lines.get("COMPOSE_PROFILES") == "split" else ("vault",)
            return _Proc(0, "".join(name + "\n" for name in names) if running else "")
        if cmd[:2] == ["docker", "run"] and "app.core.start_check" in cmd:
            asked.append(cmd[cmd.index("app.core.start_check") - 2])           # the image asked
            return _Proc(0, _answer_of_the_image(cmd, k["env"]))
        if cmd[:3] == ["docker", "image", "inspect"]:
            return _Proc(0, "sha256:abc\n")
        if cmd[:2] == ["docker", "run"] and "app.core.internal_tls" in cmd:
            # The certificates for the database and the cache (INTERNAL_TLS=on), there already.
            return _Proc(0, json.dumps({"ok": True, "usable": True, "changed": [], "certificates": {}}))
        if cmd[:2] == ["git", "symbolic-ref"]:
            return _Proc(0, "main\n")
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


def _tool(tmp_path, monkeypatch, *extra, image=None, split=False, running=True):
    _write_env(tmp_path, *extra, image=image, split=split)
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    calls, asked = [], []
    monkeypatch.setattr(dv.subprocess, "run", _docker(str(tmp_path), calls, asked, running))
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
    assert exc.value.code == 1 and REFUSED in said and "DOCKVAULT_IMAGE in .env was not changed" in said, said
    assert "Nothing was recreated: the deployment keeps running as it is" in said and "AUDIT_CHAIN_KEY" not in said
    assert _compose(calls, "pull") and asked == ["ghcr.io/dockvault/vault:v0.2.0"], (calls, asked)
    assert recreated == [] and (tmp_path / ".env").read_bytes() == before


@pytest.mark.parametrize("stderr,says,not_says", [
    ("/usr/local/bin/python: No module named app.core.start_check", "(an image from before that check)",
     "Docker could not run it"),
    ("docker: Error response from daemon: failed to create task", "(Docker could not run it: docker: Error response "
     "from daemon: failed to create task)", "an image from before that check")],
    ids=["older-image", "docker-failed"])
def test_an_image_that_cannot_be_asked_is_started_as_before_and_the_reason_is_named(tmp_path, monkeypatch, capsys,
                                                                                    stderr, says, not_says):
    tool, calls, asked = _tool(tmp_path, monkeypatch, image="ghcr.io/dockvault/vault:v0.36.1")
    real = dv.subprocess.run

    def run(cmd, **k):
        if cmd[:2] == ["docker", "run"] and "app.core.start_check" in cmd:
            calls.append(list(cmd))
            return _Proc(1, "", stderr)
        return real(cmd, **k)
    monkeypatch.setattr(dv.subprocess, "run", run)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    tool.start()
    said = _said(capsys)
    assert _compose(calls, "up") and "Could not ask ghcr.io/dockvault/vault:v0.36.1" in said, said
    assert says in said and not_says not in said, said


def test_a_compose_file_that_lists_none_of_the_apps_services_says_it_could_not_ask(tmp_path, monkeypatch, capsys):
    tool, calls, asked = _tool(tmp_path, monkeypatch, *PERSONAL_WITH_SFTP, image="ghcr.io/dockvault/vault:v0.36.1")
    real = dv.subprocess.run

    def run(cmd, **k):
        if cmd[:2] == ["docker", "compose"] and "config" in cmd:
            calls.append(list(cmd))
            return _Proc(0, json.dumps({"services": {"vault-db": {"image": "postgres", "environment": {}}}}))
        return real(cmd, **k)
    monkeypatch.setattr(dv.subprocess, "run", run)
    tool._refuse_what_the_vault_refuses()
    said = _said(capsys)
    assert asked == [] and ("Could not ask the vault whether it starts on this .env: Compose lists none of its "
                            "services (vault, vault-api, vault-sftp) for it.") in said, said


# --------------------------------------------------------------------------- what a refusal says, and when it is asked


def test_the_names_whose_values_are_not_given_are_the_secrets_and_no_other_setting():
    """Every setting the vault reads is given to the check by its name, except those whose name ends in a secret's
    word or names the database's address: a setting that only contains such a word is checked like any other."""
    from app.core.config import Settings
    names = {name.upper() for name in Settings.model_fields}
    dropped = {name for name in names if dv._SECRET_NAME.search(name)}
    assert dropped == {"ADMIN_PASSWORD", "AUDIT_CHAIN_KEY", "AUDIT_FINGERPRINT_KEY", "CALL_MEDIA_KEY",
                       "CALL_MEDIA_SECRET", "CALL_TURN_SECRET", "DATABASE_URL", "ENCRYPTION_KEY", "INVITE_TOKEN_PEPPER",
                       "JWT_SECRET_KEY", "LOG_TOKEN_PEPPER", "REDIS_PASSWORD"}, sorted(dropped)
    kept = names - dropped
    assert {"JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "RATE_LIMIT_SFTP_KEY_ATTEMPTS", "ZK_KEY_PROOF_ENFORCE",
            "DEVICE_SECRET_ROTATION_GRACE_MINUTES", "DEVICE_SECRET_REUSE_HARD_REVOKE", "SETTINGS_LOCKED_KEYS",
            "SFTP_HOST_KEY_PATH", "API_SSL_KEYFILE", "COMPLIANCE_PASSWORD_VAULTS"} <= kept, sorted(kept)
    # Outside the settings: the encrypted credential store's own secrets are not given either.
    assert dv._SECRET_NAME.search("MASTER_PASSWORD_HASH") and dv._SECRET_NAME.search("MASTER_KEY_SALT")
    assert dv._SECRET_NAME.search("VAULT_DB_PASSWORD") and dv._SECRET_NAME.search("SOME_CREDENTIAL_FILE")


def test_a_setting_whose_name_only_contains_a_secrets_word_is_refused_before_anything_is_recreated(
        tmp_path, monkeypatch, capsys):
    tool, calls, asked = _tool(tmp_path, monkeypatch, "JWT_ACCESS_TOKEN_EXPIRE_MINUTES=abc",
                               image="ghcr.io/dockvault/vault:v0.36.1")
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: pytest.fail("the deployment was started"))
    with pytest.raises(SystemExit) as exc:
        tool.start()
    said = _said(capsys)
    assert exc.value.code == 1, said
    assert ("The vault would not start: One or more runtime settings have an invalid value: "
            "JWT_ACCESS_TOKEN_EXPIRE_MINUTES") in said, said
    assert not _compose(calls, "up") and not _compose(calls, "down"), calls


def test_a_refusal_when_the_deployment_is_down_says_it_stays_down(tmp_path, monkeypatch, capsys):
    tool, calls, asked = _tool(tmp_path, monkeypatch, *PERSONAL_WITH_SFTP, image="ghcr.io/dockvault/vault:v0.36.1",
                               running=False)
    with pytest.raises(SystemExit) as exc:
        tool.start()
    said = _said(capsys)
    assert exc.value.code == 1 and REFUSED in said and "Nothing was started: the deployment is stopped." in said, said
    assert "keeps running" not in said, said
    assert not _compose(calls, "up"), calls


def test_a_start_that_fails_before_it_recreates_leaves_no_later_recreate_unasked(tmp_path, monkeypatch, capsys):
    """restart asks, takes the deployment down, and runs start; a start that fails before it recreates (here Docker
    refuses the containers' log settings) leaves nothing that would let the next recreate in the same run skip the
    question."""
    tool, calls, asked = _tool(tmp_path, monkeypatch, image="ghcr.io/dockvault/vault:v0.36.1")
    readable = iter([True, False])
    monkeypatch.setattr(tool, "_container_logs_readable", lambda: next(readable, True))
    monkeypatch.setattr(tool, "_tail_logs", lambda *a, **k: False)
    with pytest.raises(SystemExit):
        tool.restart(argparse.Namespace(non_interactive=True))
    assert len(asked) == 1 and not _compose(calls, "up"), calls
    with (tmp_path / ".env").open("a", encoding="utf-8", newline="") as handle:
        handle.write("".join(line + "\n" for line in PERSONAL_WITH_SFTP))
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc:
        tool.start()
    said = _said(capsys)
    assert exc.value.code == 1 and REFUSED in said and len(asked) == 2, (said, asked)
    assert not _compose(calls, "up"), calls


def test_a_key_change_refuses_before_the_old_key_is_set_aside_or_env_is_written(tmp_path, monkeypatch, capsys):
    tool, calls, asked = _tool(tmp_path, monkeypatch, *PERSONAL_WITH_SFTP, "AUDIT_CHAIN_KEY='%s'" % dv.gen_hex(32),
                               image="ghcr.io/dockvault/vault:v0.36.1")
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _p: True)
    monkeypatch.setattr(tool, "_audit_tool", lambda *a, **k: pytest.fail("the audit tool was asked"))
    before = (tmp_path / ".env").read_bytes()
    with pytest.raises(SystemExit) as exc:
        tool.audit(dv.build_parser().parse_args(["audit", "change-key", "--yes"]))
    said = _said(capsys)
    assert exc.value.code == 1 and REFUSED in said, said
    assert "Nothing changed: no key was written, and the deployment is as it was." in said, said
    assert (tmp_path / ".env").read_bytes() == before
    kept = Path(dv.kept_chain_key_path(str(tmp_path), dv.volume_prefix(dv.parse_env(before.decode("utf-8")))))
    assert not kept.exists() and sorted(p.name for p in tmp_path.iterdir() if p.name != ".audit-chain-key.lock") == [
        ".env"], sorted(p.name for p in tmp_path.iterdir())
    assert not _compose(calls, "up"), calls


def _an_update(tmp_path, monkeypatch, versions, *extra, image):
    """The tool, about to update from ``versions[0]`` to ``versions[1]`` (a direct edge), with the .env ``extra``."""
    (tmp_path / "VERSION").write_text(versions[0] + "\n", encoding="utf-8", newline="")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "upgrade-matrix.json").write_text(json.dumps({
        "schema_version": 1, "about": "test", "kinds": {"direct": "a"},
        "versions": {versions[0]: {"released": "2026-01-01", "notes": "a"},
                     versions[1]: {"released": "2026-01-02", "notes": "b"}},
        "edges": [{"from": versions[0], "to": versions[1], "kind": "direct", "reversible": True,
                   "requires_backup": False}]}), encoding="utf-8", newline="")
    tool, calls, asked = _tool(tmp_path, monkeypatch, *extra, image=image)
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _p: True)
    monkeypatch.setattr(dv, "fetch_release_tags", lambda *a, **k: [])
    monkeypatch.setattr(dv, "fetch_main_lifecycle_matrix", lambda *a, **k: None)
    monkeypatch.setattr(dv, "fetch_upgrade_matrix", lambda tag, root=None, opener=None: (
        (json.loads((Path(root) / "docs" / "upgrade-matrix.json").read_text(encoding="utf-8")), "the test matrix")
        if root else (None, "no upgrade matrix could be read")))
    monkeypatch.setattr(tool, "_running_version", lambda *a, **k: (versions[0], "the running container"))
    monkeypatch.setattr(tool, "_do_backup", lambda env, args: None)
    monkeypatch.setattr(tool, "_refuse_older_build", lambda *a, **k: None)
    return tool, calls, asked


def test_an_update_that_wrote_a_chain_key_says_so_when_the_pulled_release_refuses(tmp_path, monkeypatch, capsys):
    tool, calls, asked = _an_update(tmp_path, monkeypatch, ("0.34.0", "0.34.1"), *PERSONAL_WITH_SFTP,
                                    image="ghcr.io/dockvault/vault:v0.34.0")
    assert "AUDIT_CHAIN_KEY" not in dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    monkeypatch.setattr(tool, "_recreate_stack", lambda build: pytest.fail("the stack was recreated"))
    with pytest.raises(SystemExit) as exc:
        tool.update(argparse.Namespace(tag="v0.34.1", source=False, yes=True, non_interactive=True, dry_run=False,
                                       backup_verified=False, no_chain_key=False))
    said = _said(capsys)
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert exc.value.code == 1 and REFUSED in said and env.get("AUDIT_CHAIN_KEY"), said
    assert env["DOCKVAULT_IMAGE"] == "ghcr.io/dockvault/vault:v0.34.0" and "as they were" not in said, said
    assert ("DOCKVAULT_IMAGE in .env was not changed. Nothing was recreated: the deployment keeps running as it is. "
            "AUDIT_CHAIN_KEY, which this update wrote into .env before, stays there") in said, said


def test_a_source_update_that_is_refused_says_what_it_changed_and_how_to_go_back(tmp_path, monkeypatch, capsys):
    tool, calls, asked = _an_update(tmp_path, monkeypatch, ("0.1.0", "0.2.0"), *PERSONAL_WITH_SFTP,
                                    image="ghcr.io/dockvault/vault:v0.1.0")
    with pytest.raises(SystemExit) as exc:
        tool.update(argparse.Namespace(tag="v0.2.0", source=True, yes=True, non_interactive=True, dry_run=False,
                                       backup_verified=False))
    said = _said(capsys)
    assert exc.value.code == 1 and REFUSED in said and BUILT_NOT_STARTED in said, said
    assert ("This step changed: the checkout is now at v0.2.0 (it was at main: git checkout main goes back); "
            "DOCKVAULT_IMAGE in .env is now %s (it was ghcr.io/dockvault/vault:v0.1.0)." % dv.LOCAL_IMAGE) in said, said
    assert ["git", "checkout", "v0.2.0"] in calls and asked == [dv.LOCAL_IMAGE], (calls, asked)
    assert not _compose(calls, "up"), calls



# --------------------------------------------------------------------------- the check is the start's own


def _start_settings(values):
    """What the start refuses on ``values`` (with good secrets beside them): its first refusal's (code, message), or
    None; and what start_check answers on the same environment."""
    from pydantic import ValidationError
    from app.core import start_check
    from app.core.config import RuntimeBootstrapError, Settings, _validate_runtime_settings, unreadable_settings
    secrets = {"DATABASE_URL": "postgresql://u:p@db/x", "ENCRYPTION_KEY": dv.gen_fernet_key(),
               "JWT_SECRET_KEY": dv.gen_hex(32)}
    with _only_environment({**secrets, **values}):
        try:
            _validate_runtime_settings(Settings())
            started = None
        except RuntimeBootstrapError as exc:
            started = (exc.code, exc.safe_message)
        except ValidationError as exc:              # as initialize_runtime says it (test_runtime_bootstrap.py)
            started = ("settings-invalid", unreadable_settings(exc))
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
    {"ADMIN_API_PORT": "eighty", "RUN_SFTP": "perhaps"},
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
