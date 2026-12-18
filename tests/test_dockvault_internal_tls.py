"""dockvault.py's side of encrypted database and cache connections, offline (docs/design/database-and-cache-encryption.md):
setup writes INTERNAL_TLS=on, every start makes tls/ and (with it on) the certificates with the image about to start
before anything is taken down, an image from before 0.40.0 turns it off, and the certificate maker runs with no
network, no capability and the right user. Docker is never run here: its answers are given.
"""
import importlib.util
import json
import os
import stat
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("dockvault_internal_tls_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

USABLE = {"ok": True, "usable": True, "changed": ["authority", "vault-db", "vault-redis"],
          "certificates": {"authority": {"not_after": "2029-12-17T00:00:00Z"}}}


class _Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def _cfg(**extra):
    cfg = {"server_name": "localhost", "encryption_key": "k", "jwt_secret_key": "j", "vault_db_password": "p",
           "redis_password": "r", "admin_username": "admin", "admin_email": "a@example.com",
           "admin_password": "pw", "compose_profiles": "combined"}
    cfg.update(extra)
    return cfg


def _tool(tmp_path, env_text):
    (tmp_path / ".env").write_text(env_text, encoding="utf-8")
    return dv.DockVault(dv.Palette(False), root=str(tmp_path))


def _docker(answers, calls):
    """A subprocess.run that records each docker command and answers by its first words."""
    def run(argv, *a, **k):
        calls.append(list(argv))
        for prefix, proc in answers:
            if list(argv[:len(prefix)]) == list(prefix):
                return proc
        raise AssertionError("unexpected command: %s" % argv)
    return run


INFO = ("docker", "info")
MAKER = ("docker", "run")


def test_setup_writes_it_on_and_a_remapping_engine_gets_it_off():
    assert "INTERNAL_TLS=on" in dv.build_env_lines(_cfg())
    assert "INTERNAL_TLS=on" in dv.build_env_lines(_cfg(internal_tls="on"))
    assert "INTERNAL_TLS=off" in dv.build_env_lines(_cfg(internal_tls="off"))
    env = dv.parse_env("\n".join(dv.build_env_lines(_cfg())))
    assert dv.internal_tls_on(env) and env["REDIS_PASSWORD"] == "r"


def test_setup_turns_it_off_only_on_an_engine_that_remaps_users(tmp_path, monkeypatch, capsys):
    import argparse
    args = dv.build_parser().parse_args(["setup", "--non-interactive", "--server-name", "vault.example.com",
                                         "--admin-password", "Strong-Pass-1234"])
    for kind, expected in (("plain", "on"), ("rootless", "on"), ("desktop", "on"), (None, "on"), ("remapped", "off")):
        monkeypatch.setattr(dv, "docker_engine_kind", lambda *a, _k=kind, **k: _k)
        cfg = dv.DockVault(dv.Palette(False), root=str(tmp_path))._collect_setup_config(args)
        assert cfg["internal_tls"] == expected, kind
        assert ("INTERNAL_TLS=%s" % expected) in dv.build_env_lines(cfg)
        assert ("userns-remap" in capsys.readouterr().out) is (kind == "remapped")
    assert isinstance(args, argparse.Namespace)


def test_a_fresh_volume_set_keeps_what_the_source_env_says():
    for source, expected in (({}, "on"), ({"INTERNAL_TLS": "on"}, "on"), ({"INTERNAL_TLS": "off"}, "off"),
                             ({"INTERNAL_TLS": "TRUE"}, "on")):
        cfg = dv.new_set_config(dict(source, ENCRYPTION_KEY="old"), "dockvault-vault-x1", "x1")
        assert cfg["internal_tls"] == expected, source
        assert "INTERNAL_TLS=%s" % expected in dv.build_env_lines(cfg)


def test_the_words_for_on_are_the_compose_files_words():
    for path in ("deploy/docker-compose.yml", "deploy/docker-compose.secure.yml"):
        text = (ROOT / path).read_text(encoding="utf-8")
        assert text.count("|".join(dv.INTERNAL_TLS_ON_WORDS) + ")") == 2, path
    for value, on in (("on", True), ("ON", True), (" yes ", True), ("1", True), ("true", True), ("off", False),
                      ("", False), (None, False), ("y", False), ("enabled", False)):
        assert dv.internal_tls_on({"INTERNAL_TLS": value}) is on, value
    assert dv.internal_tls_on({}) is False


def test_update_never_copies_it_from_the_example():
    example = "REDIS_PASSWORD=\nINTERNAL_TLS=on\n# INTERNAL_TLS_CA_FILE=/app/tls/ca.pem\n"
    assert dv.never_copied_from_example("INTERNAL_TLS")
    added = dict(dv.missing_example_lines(example, "ENCRYPTION_KEY=x\n"))
    assert "INTERNAL_TLS" not in added and "REDIS_PASSWORD" not in added
    assert added["INTERNAL_TLS_CA_FILE"] == "# INTERNAL_TLS_CA_FILE=/app/tls/ca.pem"


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_the_folders_are_made_with_their_modes(tmp_path):
    base = dv.prepare_tls_folders(str(tmp_path))
    assert base == str(tmp_path / "tls")
    modes = {name: stat.S_IMODE(os.stat(tmp_path / "tls" / name).st_mode) for name in ("", "ca", "db", "redis")}
    assert modes == {"": 0o700, "ca": 0o755, "db": 0o700, "redis": 0o700}
    os.chmod(tmp_path / "tls" / "db", 0o777)
    dv.prepare_tls_folders(str(tmp_path))
    assert stat.S_IMODE(os.stat(tmp_path / "tls" / "db").st_mode) == 0o700


@pytest.mark.parametrize("out, kind", [
    ("Ubuntu 24.04.1 LTS|name=apparmor,name=seccomp,profile=builtin,name=cgroupns", "plain"),
    ("Ubuntu 24.04.1 LTS|name=seccomp,profile=builtin,name=rootless,name=cgroupns", "rootless"),
    ("Debian GNU/Linux 12|name=apparmor,name=seccomp,profile=builtin,name=userns", "remapped"),
    ("Docker Desktop|name=seccomp,profile=unconfined,name=cgroupns", "desktop"),
])
def test_the_engine_kind(out, kind):
    assert dv.docker_engine_kind(run=lambda *a, **k: _Proc(0, out + "\n")) == kind
    assert dv.docker_engine_kind(run=lambda *a, **k: _Proc(1, "", "Cannot connect")) is None


def test_the_maker_runs_as_the_owner_of_tls_on_a_rootful_engine(tmp_path):
    st = os.stat(tmp_path)
    assert dv.tls_maker_user("plain", str(tmp_path)) == "%d:%d" % (st.st_uid, st.st_gid)
    assert dv.tls_maker_user("rootless", str(tmp_path)) == "0:0"
    assert dv.tls_maker_user("remapped", str(tmp_path)) == "0:0"
    assert dv.tls_maker_user("desktop", str(tmp_path)) is None
    assert dv.tls_maker_user(None, str(tmp_path)) is None


def test_the_maker_has_no_network_no_capability_and_status_reads_only(tmp_path):
    argv = dv.tls_maker_argv("img:1", str(tmp_path), user="1000:1000")
    for flag in (["--network", "none"], ["--read-only"], ["--cap-drop", "ALL"],
                 ["--security-opt", "no-new-privileges"], ["--user", "1000:1000"], ["--entrypoint", "python"]):
        assert any(argv[i:i + len(flag)] == flag for i in range(len(argv))), flag
    assert "--cap-add" not in argv
    assert argv[-5:] == ["img:1", "-m", "app.core.internal_tls", "ensure", "/tls"]
    assert argv[argv.index("-v") + 1].endswith(":/tls")
    status = dv.tls_maker_argv("img:1", str(tmp_path), action="status")
    assert status[status.index("-v") + 1].endswith(":/tls:ro") and "--user" not in status
    assert dv.tls_maker_argv("img:1", str(tmp_path), force=True)[-1] == "--force"
    desktop = dv.tls_maker_argv("img:1", str(tmp_path), desktop=True)
    assert "DAC_OVERRIDE" in desktop and "FOWNER" in desktop and desktop.count("--cap-add") == 2


def test_what_the_maker_answers(tmp_path):
    def answer(proc):
        return dv.run_tls_maker("img:1", str(tmp_path), kind="plain", run=lambda *a, **k: proc)
    assert answer(_Proc(0, "noise\n" + json.dumps(USABLE) + "\n")) == (USABLE, None)
    bad = {"ok": True, "usable": False, "changed": [], "certificates": {"vault-db": {"problem": "expired"},
                                                                         "authority": {}}}
    assert answer(_Proc(1, json.dumps(bad)))[1] == "vault-db: expired"
    assert answer(_Proc(1, json.dumps({"usable": False, "error": "PermissionError: Permission denied"})))[1] == \
        "PermissionError: Permission denied"
    old = _Proc(1, "", "/usr/local/bin/python: No module named app.core.internal_tls\n")
    assert answer(old) == (None, "older image")
    assert answer(_Proc(125, "", "Unable to find image 'img:1' locally\n"))[1].startswith("Docker could not run it")


def test_off_makes_the_folders_and_runs_no_docker(tmp_path, monkeypatch):
    tool = _tool(tmp_path, "COMPOSE_PROFILES=combined\nREDIS_PASSWORD=\n")
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([], calls))
    assert tool._ensure_internal_tls() is True
    assert calls == [] and (tmp_path / "tls" / "db").is_dir() and (tmp_path / "tls" / "ca").is_dir()


def test_on_makes_the_certificates_with_the_image_about_to_start(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=abc\nDOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.40.0\n")
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([(INFO, _Proc(0, "Linux|name=seccomp\n")),
                                                       (MAKER, _Proc(0, json.dumps(USABLE)))], calls))
    assert tool._ensure_internal_tls() is True
    maker = [c for c in calls if c[:2] == ["docker", "run"]]
    assert len(maker) == 1 and "ghcr.io/dockvault/vault:v0.40.0" in maker[0] and "--force" not in maker[0]
    assert "the database's certificate" in capsys.readouterr().out
    assert tool._ensure_internal_tls(force=True) is True
    assert [c for c in calls if c[:2] == ["docker", "run"]][-1][-1] == "--force"
    # A build from source: the local image.
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=abc\n")
    assert tool._ensure_internal_tls() is True
    assert dv.LOCAL_IMAGE in [c for c in calls if c[:2] == ["docker", "run"]][-1]


def test_on_with_an_empty_cache_password_writes_one(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=\n")
    monkeypatch.setattr(dv.subprocess, "run", _docker([(INFO, _Proc(0, "Linux|\n")),
                                                       (MAKER, _Proc(0, json.dumps(USABLE)))], []))
    assert tool._ensure_internal_tls() is True
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert len(env["REDIS_PASSWORD"]) == 48 and env["INTERNAL_TLS"] == "on"
    assert env["REDIS_PASSWORD"] not in capsys.readouterr().out
    # Given from a file, which the cache's container does not read: refused, with nothing changed.
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD_FILE=/run/secrets/redis\n")
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([], calls))
    assert tool._ensure_internal_tls() is False and calls == []
    assert "REDIS_PASSWORD_FILE" in capsys.readouterr().out


def test_an_image_from_before_it_turns_it_off_and_says_so(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=abc\nDOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.39.0\n")
    old = _Proc(1, "", "/usr/local/bin/python: No module named app.core.internal_tls\n")
    monkeypatch.setattr(dv.subprocess, "run", _docker([(INFO, _Proc(0, "Linux|\n")), (MAKER, old)], []))
    assert tool._ensure_internal_tls() is True
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert env["INTERNAL_TLS"] == "off" and env["REDIS_PASSWORD"] == "abc"
    assert "from before 0.40.0" in capsys.readouterr().out


def test_certificates_that_cannot_be_made_stop_the_start(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=abc\nCOMPOSE_PROFILES=combined\n")
    denied = _Proc(1, json.dumps({"usable": False, "error": "PermissionError: Permission denied"}))
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([(INFO, _Proc(0, "Linux|name=userns\n")),
                                                       (MAKER, denied)], calls))
    assert tool._ensure_internal_tls() is False
    out = capsys.readouterr().out
    assert "could not be made (PermissionError: Permission denied)" in out and "userns-remap" in out
    # Nothing in .env changed.
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["INTERNAL_TLS"] == "on"
    # And the stack is neither taken down nor started.
    dc = []
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: dc.append(a) or _Proc(0, "{}"))
    monkeypatch.setattr(tool, "_refuse_what_the_vault_refuses", lambda *a, **k: None)
    assert tool._recreate_stack(build=False) is False
    assert not [a for a in dc if a and a[0] in ("up", "rm", "stop", "down")]


def test_every_start_makes_the_certificates_before_up(tmp_path, monkeypatch):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=abc\nCOMPOSE_PROFILES=combined\n")
    order = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([(INFO, _Proc(0, "Linux|\n")),
                                                       (MAKER, _Proc(0, json.dumps(USABLE)))], order))
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: order.append(list(a)) or _Proc(0, "{}"))
    monkeypatch.setattr(tool, "_refuse_what_the_vault_refuses", lambda *a, **k: None)
    assert tool._recreate_stack(build=False) is True
    made = [i for i, c in enumerate(order) if c[:2] == ["docker", "run"]]
    up = [i for i, c in enumerate(order) if c and c[0] == "up"]
    assert made and up and made[0] < up[0]


def test_the_check_of_env_starts_the_database_without_tls(tmp_path, monkeypatch):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=abc\nCOMPOSE_PROFILES=combined\n")
    monkeypatch.setattr(dv, "container_running", lambda name: False)
    seen = []
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: seen.append((a, k)) or _Proc(0))
    assert tool._start_db_only() is True
    (args, kwargs), = seen
    assert args == ("up", "-d", dv.DB_CONTAINER) and kwargs["env"]["INTERNAL_TLS"] == "off"
    assert (tmp_path / "tls" / "db").is_dir()


def test_the_dates_and_the_warnings(tmp_path):
    import datetime
    (tmp_path / "dates.json").write_text(json.dumps({"certificates": {
        "authority": {"not_before": "2026-12-18T00:00:00Z", "not_after": "2029-12-17T00:00:00Z"},
        "vault-db": {"not_after": "2027-01-10T00:00:00Z"}, "vault-redis": {"not_after": "2026-12-01T00:00:00Z"}}}),
        encoding="utf-8")
    dates = dv.tls_dates(str(tmp_path))
    assert set(dates) == {"authority", "vault-db", "vault-redis"}
    now = datetime.datetime(2026, 12, 18, tzinfo=datetime.timezone.utc)
    warnings = dv.tls_date_warnings(dates, now=now)
    assert warnings == ["the database's certificate ends on 2027-01-10 (in 23 days)",
                        "the cache's certificate ended on 2026-12-01"]
    assert dv.tls_dates(str(tmp_path / "none")) == {}


def _restart_tool(tmp_path, monkeypatch, maker):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=abc\nCOMPOSE_PROFILES=combined\n"
                           "DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.40.0\n")
    order = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([(INFO, _Proc(0, "Linux|\n")), (MAKER, maker)], order))
    for name, value in (("_container_logs_readable", True), ("_ensure_release_image", True)):
        monkeypatch.setattr(tool, name, lambda *a, _v=value, **k: _v)
    for name in ("_refuse_incomplete_restore", "_refuse_a_taken_admin_port", "_say_sign_in_address",
                 "_refuse_what_the_vault_refuses"):
        monkeypatch.setattr(tool, name, lambda *a, **k: None)
    monkeypatch.setattr(tool, "_tear_down_containers", lambda *a, **k: order.append(["taken down"]))
    monkeypatch.setattr(tool, "start", lambda *a, **k: order.append(["started"]))
    return tool, order


def test_restart_makes_the_certificates_before_it_takes_anything_down(tmp_path, monkeypatch, capsys):
    import argparse
    tool, order = _restart_tool(tmp_path, monkeypatch, _Proc(0, json.dumps(USABLE)))
    tool.restart(argparse.Namespace(non_interactive=True))
    made = [i for i, c in enumerate(order) if c[:2] == ["docker", "run"]]
    assert made and made[0] < order.index(["taken down"]) < order.index(["started"])
    # Certificates that cannot be made: nothing is taken down.
    denied = _Proc(1, json.dumps({"usable": False, "error": "PermissionError: Permission denied"}))
    tool, order = _restart_tool(tmp_path, monkeypatch, denied)
    with pytest.raises(SystemExit):
        tool.restart(argparse.Namespace(non_interactive=True))
    assert ["taken down"] not in order and ["started"] not in order
    assert "Nothing was taken down" in capsys.readouterr().out


def test_a_release_image_is_made_present_before_its_certificate_maker_runs(tmp_path, monkeypatch):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=abc\nCOMPOSE_PROFILES=combined\n"
                           "DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.40.0\n")
    order = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([
        (INFO, _Proc(0, "Linux|\n")), (MAKER, _Proc(0, json.dumps(USABLE))),
        (("docker", "image", "inspect"), _Proc(1, "")), (("docker", "pull"), _Proc(0, "")),
        (("docker", "compose"), _Proc(0, "{}"))], order))
    monkeypatch.setattr(tool, "_refuse_what_the_vault_refuses", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_container_logs_readable", lambda: True)
    assert tool._start_secure_stack() is True
    pulled = [i for i, c in enumerate(order) if "pull" in c]
    made = [i for i, c in enumerate(order) if c[:2] == ["docker", "run"]]
    up = [i for i, c in enumerate(order) if c[:2] == ["docker", "compose"] and "up" in c]
    assert pulled and made and up and pulled[0] < made[0] < up[0], order
