"""Unit tests for the host-side management tool (dockvault.py).

Loaded by file path (the module is pure stdlib — no app imports), so these run without a live
instance: the tested surface is the pure colour/prompt/menu/step-tracker logic, the arg-mode
routing, and the docker/compose call SHAPES (via an injected/patched `run`). A subprocess smoke
covers --help. A handful of tests marked as needing a live engine do drive real Docker - they skip
cleanly when `docker` is absent."""
import argparse
import importlib.util
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import conftest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("dockvault_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)
# The real one, kept before the fixture below stands in for it (a test that stubs the commands it runs uses it).
_TIGHTEN_SECRET_FILE = dv.tighten_secret_file
# What the tool asks Docker about the deployment's containers, as loaded (before conftest.py answers a unit test).
_ASKS_DOCKER_ABOUT_THE_DEPLOYMENT = {name: getattr(dv, name) for name in (
    "container_running", "container_paused", "container_exists", "admin_bootstrap_done", "read_key_canary")}


@pytest.fixture(autouse=True)
def _keep_secret_acl_changes_hermetic(monkeypatch):
    """Unit tests never change the host ACL of their temporary secret files."""
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)


def _host_digest(src_dir, archive_name, **_k):
    """archive_digest_in_docker as a Docker that sees this host's folder answers: the archive's own SHA-256."""
    import hashlib
    with open(os.path.join(src_dir, archive_name), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest(), ""


@pytest.fixture(autouse=True)
def _docker_sees_the_host_folder(request, monkeypatch):
    """Without real Docker, the restore's look at each archive through Docker sees what the host sees. A test
    marked docker keeps the real one."""
    if request.node.get_closest_marker("docker") is None:
        monkeypatch.setattr(dv, "archive_digest_in_docker", _host_digest, raising=False)


def _tgz(path, files=None):
    """Write a small real tar.gz at `path` (what a volume archive is), holding `files` ({name: bytes})."""
    import tarfile
    with tarfile.open(str(path), "w:gz") as tar:
        for name, data in (files or {"marker.txt": b"x"}).items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


class _Proc:
    """A stand-in for subprocess.CompletedProcess (injected `run` return value)."""
    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


class _TTY:
    def isatty(self):
        return True


class _NoTTY:
    def isatty(self):
        return False


def test_color_enabled_decision():
    assert dv.color_enabled(_TTY(), {}) is True
    assert dv.color_enabled(_NoTTY(), {}) is False           # not a TTY -> plain
    assert dv.color_enabled(_TTY(), {"NO_COLOR": ""}) is False   # NO_COLOR present (any value) -> off
    assert dv.color_enabled(_TTY(), {"NO_COLOR": "1"}) is False
    assert dv.color_enabled(_NoTTY(), {"DOCKVAULT_FORCE_COLOR": "1"}) is True  # forced


def test_palette_enabled_and_disabled():
    plain = dv.Palette(False)
    assert plain.paint("hi", "red", "bold") == "hi"          # disabled -> unchanged
    colored = dv.Palette(True)
    out = colored.paint("hi", "red")
    assert out.startswith("\033[31m") and out.endswith("\033[0m") and "hi" in out
    assert colored.paint("hi") == "hi"                        # no names -> unchanged


def test_parse_yes_no():
    assert dv.parse_yes_no("y") is True
    assert dv.parse_yes_no("YES") is True
    assert dv.parse_yes_no("n") is False
    assert dv.parse_yes_no("no") is False
    assert dv.parse_yes_no("", default=True) is True
    assert dv.parse_yes_no("", default=False) is False
    assert dv.parse_yes_no("maybe") is None                  # unrecognised -> re-prompt sentinel


def test_parse_menu_choice():
    assert dv.parse_menu_choice("1", 6) == 1
    assert dv.parse_menu_choice(" 6 ", 6) == 6
    assert dv.parse_menu_choice("7", 6) is None              # out of range
    assert dv.parse_menu_choice("0", 6) == 0                 # back/quit sentinel
    assert dv.parse_menu_choice("q", 6) == 0
    assert dv.parse_menu_choice("QUIT", 6) == 0
    assert dv.parse_menu_choice("x", 6) is None


def test_render_steps():
    steps = ["Collect settings", "Write .env", "Start stack"]
    assert dv.render_steps(steps, 0) == ["[>] Collect settings", "[ ] Write .env", "[ ] Start stack"]
    assert dv.render_steps(steps, 1) == ["[x] Collect settings", "[>] Write .env", "[ ] Start stack"]
    assert dv.render_steps(steps, 3) == ["[x] Collect settings", "[x] Write .env", "[x] Start stack"]


def test_menu_handlers_all_resolve():
    app = dv.DockVault(dv.Palette(False))
    for key, _label in dv.MENU:
        assert callable(app.handler(key)), "no handler for %s" % key
    assert app.handler("does-not-exist") is None


def test_build_parser_accepts_every_menu_command():
    parser = dv.build_parser()
    for key, _label in dv.MENU:
        assert parser.parse_args([key]).command == key
    assert parser.parse_args([]).command is None             # no subcommand -> interactive


def test_arg_mode_routes_to_handler(monkeypatch):
    calls = []
    monkeypatch.setattr(dv.DockVault, "volumes", lambda self, args=None: calls.append("volumes"))
    rc = dv.main(["volumes"])
    assert rc == 0 and calls == ["volumes"]


def test_menu_render_eof_is_clean(monkeypatch, capsys):
    # Feeding EOF to the interactive menu returns cleanly (no crash), after rendering the menu.
    monkeypatch.setattr("builtins.input", lambda *a, **k: (_ for _ in ()).throw(EOFError()))
    dv.DockVault(dv.Palette(False)).run_menu()
    out = capsys.readouterr().out
    assert "DockVault management" in out
    for _key, label in dv.MENU:
        assert label in out


def test_docker_available_missing_unreachable_and_ok(monkeypatch):
    monkeypatch.setattr(dv.shutil, "which", lambda name: None)
    ok, msg = dv.docker_available()
    assert ok is False and "not found" in msg
    monkeypatch.setattr(dv.shutil, "which", lambda name: "/usr/bin/docker")

    class _Rc:
        def __init__(self, rc):
            self.returncode = rc
    bad, msg2 = dv.docker_available(run=lambda *a, **k: _Rc(1))
    assert bad is False and "not reachable" in msg2

    def _raise(*a, **k):
        raise subprocess.TimeoutExpired("docker", 25)
    err, msg3 = dv.docker_available(run=_raise)      # daemon hang / exec failure -> graceful bail
    assert err is False and "could not run docker" in msg3

    good, _ = dv.docker_available(run=lambda *a, **k: _Rc(0))
    assert good is True


def test_dockvault_excluded_from_image():
    di = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
    assert "dockvault.py" in di, "dockvault.py (host tooling) must be excluded from the shipped image"


def test_help_smoke():
    proc = subprocess.run([sys.executable, str(ROOT / "dockvault.py"), "--help"],
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    assert "DockVault management tool" in proc.stdout


# --- Setup flow: secrets + .env authoring (pure core) ----------------------------------------
def test_gen_secrets_format():
    import base64
    fk = dv.gen_fernet_key()
    assert len(base64.urlsafe_b64decode(fk)) == 32          # a Fernet key wraps 32 bytes
    h = dv.gen_hex(16)
    assert len(h) == 32 and all(c in "0123456789abcdef" for c in h)
    assert dv.gen_fernet_key() != dv.gen_fernet_key()       # random each call


def test_validate_server_name():
    assert dv.validate_server_name("vault.example.com")
    assert dv.validate_server_name("10.0.0.5")
    assert not dv.validate_server_name("")
    assert not dv.validate_server_name("vault.example.com.")    # a dot at its end: no sign-in is built on it
    # The characters alone (an SFTP host, a certificate's subject): the dot at the end is among them.
    assert dv.plain_host_name("sftp.example.com.") and dv.plain_host_name("10.0.0.5")
    assert not dv.plain_host_name("") and not dv.plain_host_name("bad name") and not dv.plain_host_name("a;b")
    # Said in words that fit what was typed.
    assert dv.server_name_problem("vault.example.com") is None and dv.server_name_problem("10.0.0.5") is None
    assert dv.server_name_problem("vault.example.com.") == "write the host name without the dot at its end"
    for bad in ("", None, "bad name", "a;b", "bad name."):
        assert dv.server_name_problem(bad) == "letters, digits, dots, hyphens only", bad
    assert not dv.validate_server_name("bad name")          # space
    assert not dv.validate_server_name("a;b")               # metachar


def test_admin_password_problem():
    assert dv.admin_password_problem("") is None                            # blank OK (post-bootstrap)
    assert dv.admin_password_problem("REPLACE_ME") is not None              # shipped placeholder, always
    assert dv.admin_password_problem("REPLACE_ME", "development") is not None
    assert dv.admin_password_problem("password", "production") is not None  # weak in production
    assert dv.admin_password_problem("weakpass", "production") is not None  # <12 in production
    assert dv.admin_password_problem("weakpass", "development") is None     # dev lenient
    assert dv.admin_password_problem("has'quote12345", "production") is not None
    assert dv.admin_password_problem("Strong-Pass-1234", "production") is None


@pytest.mark.parametrize("name", ["system", "System", " sys tem", "Server_Configuration", "ｓｙｓｔｅｍ",
                                  "The server (AUDIT_LOG_RETENTION_DAYS in .env)", "erased-12345678", "Erased-x",
                                  "op@host", "a<b", "ab", "x" * 51, "it's", "tab\there"])
def test_an_admin_username_the_app_would_refuse_is_refused_before_it_reaches_env(name):
    assert dv.admin_username_problem(name)


@pytest.mark.parametrize("name", ["run-admin-0123456789abcdef0123", "run-admin-sales", "Run-Admin-x",
                                  "ｒｕｎ-ａｄｍｉｎ-x"])
def test_the_first_administrators_name_may_not_have_the_prefix(name):
    """The vault keeps names that start with run-admin- for temporary administrators, in any case or width."""
    assert dv.admin_username_problem(name) == "must not start with 'run-admin-' (kept for temporary administrators)"


@pytest.mark.parametrize("name", ["admin", "boss", "sysadmin", "systems", "ada.lovelace", "x" * 50, "run-adminx",
                                  "my-run-admin-x"])
def test_an_ordinary_admin_username_is_accepted(name):
    assert dv.admin_username_problem(name) is None


def test_setup_refuses_an_admin_username_the_server_writes_for_itself(tmp_path, monkeypatch):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = dv.build_parser().parse_args(["setup", "--non-interactive", "--server-name", "localhost",
                                         "--admin-username", "System", "--admin-password", "Strong-Pass-1234"])
    with pytest.raises(SystemExit):
        tool._collect_setup_config(args)
    (tmp_path / ".env").write_text("ADMIN_USERNAME='admin'\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        tool._apply_cli_admin_overrides(str(tmp_path / ".env"), {"ADMIN_USERNAME": "admin"}, args)
    left = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert left["ADMIN_USERNAME"] == "admin" and "ADMIN_PASSWORD" not in left      # nothing written


def test_migrate_compose_profiles():
    assert dv.migrate_compose_profiles("combined") == "combined"
    assert dv.migrate_compose_profiles("split") == "split"
    assert dv.migrate_compose_profiles("sftp") == "split"   # legacy scheme -> split
    assert dv.migrate_compose_profiles("") == "combined"
    assert dv.migrate_compose_profiles(None) == "combined"
    assert dv.migrate_compose_profiles("  SPLIT  ") == "split"


@pytest.mark.parametrize("value", ["combined,split", "split,split", "bogus"])
def test_migrate_compose_profiles_rejects_ambiguous_or_unknown_values(value):
    with pytest.raises(ValueError, match="exactly one profile"):
        dv.migrate_compose_profiles(value)


def test_profile_reconciliation_args_are_targeted_and_never_remove_volumes():
    combined = dv.profile_reconciliation_args("combined")
    split = dv.profile_reconciliation_args("split")
    assert combined == ("--profile", "split", "rm", "-s", "-f", "vault-api", "vault-sftp")
    assert split == ("--profile", "combined", "rm", "-s", "-f", "vault")
    assert "-v" not in combined + split


def test_build_env_lines_rejects_multiple_profiles():
    cfg = _reusable_env_cfg()
    cfg["compose_profiles"] = "combined,split"
    with pytest.raises(ValueError, match="exactly one profile"):
        dv.build_env_lines(cfg)


def test_build_env_lines_and_roundtrip():
    cfg = {
        "server_name": "vault.example.com",
        "encryption_key": dv.gen_fernet_key(), "jwt_secret_key": dv.gen_hex(32),
        "vault_db_password": dv.gen_hex(16), "redis_password": dv.gen_hex(24),
        "admin_username": "admin", "admin_email": "admin@example.com",
        "admin_password": "Strong-Pass-1234", "compose_profiles": "combined",
        "run_sftp": True, "update_check_enabled": True, "plan_log_pull": True,
        "log_token_pepper": dv.gen_hex(32),
    }
    env = dv.parse_env("\n".join(dv.build_env_lines(cfg)))
    for k in dv.REQUIRED_SECRET_KEYS:
        assert env.get(k), "authored .env missing %s" % k
    assert env["ENCRYPTION_KEY"] == cfg["encryption_key"]   # round-trips (quotes stripped)
    assert env["ADMIN_PASSWORD"] == "Strong-Pass-1234"
    assert env["ALLOWED_HOSTS"] == "vault.example.com" and env["SERVER_NAME"] == "vault.example.com"
    assert env["COMPOSE_PROFILES"] == "combined" and env["RUN_SFTP"] == "1"
    assert env["UPDATE_CHECK_ENABLED"] == "true"
    # log-pull opt-in writes BOTH the plan flag AND a strong pepper (closes the log-404 trap)
    assert env["PLAN_LOG_PULL"] == "true" and len(env["LOG_TOKEN_PEPPER"]) >= 32
    # with log-pull off, neither key is written (and no SFTP/update lines either)
    off = dv.parse_env("\n".join(dv.build_env_lines(dict(
        cfg, plan_log_pull=False, log_token_pepper="", run_sftp=False, update_check_enabled=False))))
    assert "PLAN_LOG_PULL" not in off and "LOG_TOKEN_PEPPER" not in off
    assert "RUN_SFTP" not in off and "UPDATE_CHECK_ENABLED" not in off


def test_env_is_reusable():
    assert dv.env_is_reusable({"ENCRYPTION_KEY": "k", "JWT_SECRET_KEY": "j", "VAULT_DB_PASSWORD": "d"}) == (True, [])
    ok, missing = dv.env_is_reusable({"ENCRYPTION_KEY": "k"})
    assert ok is False and "VAULT_DB_PASSWORD" in missing


def test_write_env_reports_tighten_result(tmp_path, monkeypatch):
    # write_env must REPORT whether it could restrict the secrets file (which holds ENCRYPTION_KEY),
    # not falsely claim success — so the caller can warn on a failed lockdown.
    p = str(tmp_path / ".env")
    monkeypatch.setattr(dv, "tighten_secret_file", lambda path: True)
    assert dv.write_env(p, ["ENCRYPTION_KEY='x'"]) is True
    assert Path(p).read_text(encoding="utf-8").startswith("ENCRYPTION_KEY")
    monkeypatch.setattr(dv, "tighten_secret_file", lambda path: False)
    assert dv.write_env(p, ["ENCRYPTION_KEY='y'"]) is False        # honest: reports the failure


def _cert_tool_available():
    if shutil.which("openssl") is not None:
        try:
            if subprocess.run(
                ["openssl", "version"], capture_output=True, timeout=10
            ).returncode == 0:
                return True
        except (OSError, subprocess.SubprocessError):
            pass
    return dv.docker_available()[0]

@pytest.fixture
def _working_cert_tool():
    if not _cert_tool_available():
        pytest.skip("needs openssl or docker for cert generation")


_SETUP = [sys.executable, str(ROOT / "dockvault.py"), "setup", "--non-interactive",
          "--server-name", "localhost", "--admin-password", "Strong-Pass-1234", "--no-start"]


@pytest.mark.docker
def test_setup_no_start_authors_env_and_cert(tmp_path, _working_cert_tool):
    env = dict(os.environ, DOCKVAULT_ROOT=str(tmp_path), NO_COLOR="1")
    proc = subprocess.run(_SETUP + ["--enable-log-pull", "--update-check"],
                          env=env, capture_output=True, text=True, timeout=240)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    parsed = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    for k in ("ENCRYPTION_KEY", "JWT_SECRET_KEY", "VAULT_DB_PASSWORD", "REDIS_PASSWORD",
              "ADMIN_USERNAME", "ADMIN_PASSWORD", "SERVER_NAME", "COMPOSE_PROFILES"):
        assert parsed.get(k), "authored .env missing %s" % k
    assert parsed["ADMIN_PASSWORD"] == "Strong-Pass-1234"
    assert parsed["PLAN_LOG_PULL"] == "true" and len(parsed.get("LOG_TOKEN_PEPPER", "")) >= 32
    assert parsed["UPDATE_CHECK_ENABLED"] == "true"
    cert = (tmp_path / "certs" / "cert.pem").read_text(encoding="utf-8", errors="ignore")
    assert "BEGIN CERTIFICATE" in cert
    key_path = tmp_path / "certs" / "key.pem"
    if os.access(str(key_path), os.R_OK):
        assert "PRIVATE KEY" in key_path.read_text(encoding="utf-8", errors="ignore")
    else:
        # Not run as root, with Docker on this host: a container handed the key to the app's user and kept it 600
        # (rather than making it world-readable), so this user no longer reads it.
        assert os.stat(key_path).st_uid == dv.APP_UID and (os.stat(key_path).st_mode & 0o777) == 0o600
        assert "re-owned to uid %d" % dv.APP_UID in proc.stdout


@pytest.mark.docker
def test_setup_reuse_does_not_regenerate(tmp_path, _working_cert_tool):
    env = dict(os.environ, DOCKVAULT_ROOT=str(tmp_path), NO_COLOR="1")
    r1 = subprocess.run(_SETUP, env=env, capture_output=True, text=True, timeout=240)
    assert r1.returncode == 0, r1.stdout + r1.stderr
    key1 = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["ENCRYPTION_KEY"]
    r2 = subprocess.run(_SETUP, env=env, capture_output=True, text=True, timeout=240)
    assert r2.returncode == 0, r2.stdout + r2.stderr
    key2 = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["ENCRYPTION_KEY"]
    assert key1 == key2, "a re-run must REUSE .env, never regenerate ENCRYPTION_KEY (the bundle invariant)"
    assert "Reusing" in r2.stdout


@pytest.mark.docker
def test_setup_new_stamps_deployment_id(tmp_path, _working_cert_tool):
    env = dict(os.environ, DOCKVAULT_ROOT=str(tmp_path), NO_COLOR="1")
    proc = subprocess.run(_SETUP, env=env, capture_output=True, text=True, timeout=240)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    did = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8")).get("DEPLOYMENT_ID", "")
    assert len(did) == 8 and all(c in "0123456789abcdef" for c in did), \
        "a fresh setup must stamp a short hex DEPLOYMENT_ID (got %r)" % did


@pytest.mark.docker
def test_setup_reuse_adopts_legacy_deployment_id(tmp_path, _working_cert_tool):
    # A pre-label ("legacy") .env carries every secret but no DEPLOYMENT_ID. Reusing it must ADOPT the
    # deployment under bundle 'default' - additive + idempotent - without regenerating any secret.
    cfg = {
        "server_name": "localhost", "encryption_key": dv.gen_fernet_key(),
        "jwt_secret_key": dv.gen_hex(32), "vault_db_password": dv.gen_hex(16),
        "redis_password": dv.gen_hex(24), "admin_username": "admin",
        "admin_email": "a@example.com", "admin_password": "Strong-Pass-1234", "compose_profiles": "combined",
    }
    legacy = dv.build_env_lines(cfg)
    assert not any(l.startswith("DEPLOYMENT_ID") for l in legacy), "seed must be truly legacy (no id)"
    (tmp_path / ".env").write_text("\n".join(legacy) + "\n", encoding="utf-8")
    env = dict(os.environ, DOCKVAULT_ROOT=str(tmp_path), NO_COLOR="1")
    r1 = subprocess.run(_SETUP, env=env, capture_output=True, text=True, timeout=240)
    assert r1.returncode == 0, r1.stdout + r1.stderr
    p1 = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert p1["DEPLOYMENT_ID"] == "default", "reuse must adopt a legacy deployment as bundle 'default'"
    assert p1["ENCRYPTION_KEY"] == cfg["encryption_key"], "reuse must NOT regenerate ENCRYPTION_KEY"
    # idempotent: a second reuse leaves DEPLOYMENT_ID=default untouched (no drift, no re-adopt)
    r2 = subprocess.run(_SETUP, env=env, capture_output=True, text=True, timeout=240)
    assert r2.returncode == 0, r2.stdout + r2.stderr
    p2 = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert p2["DEPLOYMENT_ID"] == "default" and p2["ENCRYPTION_KEY"] == cfg["encryption_key"]


def test_authored_env_key_parity_with_setup_script():
    # The tool must author the same load-bearing keys the setup-secure.sh script writes, so a
    # tool-authored .env starts the same secure stack (parity).
    cfg = {
        "server_name": "localhost", "encryption_key": dv.gen_fernet_key(),
        "jwt_secret_key": dv.gen_hex(32), "vault_db_password": dv.gen_hex(16),
        "redis_password": dv.gen_hex(24), "admin_username": "admin",
        "admin_email": "admin@example.com", "admin_password": "Strong-Pass-1234",
        "compose_profiles": "combined",
    }
    keys = set(dv.parse_env("\n".join(dv.build_env_lines(cfg))))
    for k in ("ENCRYPTION_KEY", "JWT_SECRET_KEY", "VAULT_DB_PASSWORD", "REDIS_PASSWORD",
              "ALLOWED_HOSTS", "SERVER_NAME", "ADMIN_USERNAME", "ADMIN_EMAIL", "ADMIN_PASSWORD",
              "COMPOSE_PROFILES"):
        assert k in keys, "tool .env is missing the setup-script key %s" % k


# --- Cert parity: BYO, renewal hook, userns, ports -------------------------------------------
def test_key_is_encrypted():
    assert dv.key_is_encrypted("-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc\n")
    assert not dv.key_is_encrypted("-----BEGIN PRIVATE KEY-----\nabc\n")
    assert not dv.key_is_encrypted("")


def test_render_renewal_hook():
    hook = dv.render_renewal_hook("/opt/vault", "/opt/vault/certs", "vault.example.com", "vault-api")
    assert hook.startswith("#!/bin/bash")
    assert "LIVE=/etc/letsencrypt/live/vault.example.com" in hook and '"$LIVE/fullchain.pem"' in hook
    assert "openssl x509" in hook and "openssl pkey" in hook            # validates the renewed pair
    assert '[ -n "$_c" ]' in hook                                       # non-empty guard (missing openssl -> fail)
    assert 'mv -fT "$T/key.pem" key.pem' in hook                        # atomic swap, replacing the name
    assert "docker restart vault-api" in hook                           # restarts so uvicorn reloads
    # Run as root by certbot: nothing of the checkout (its compose file, its .env) is read. The hook's behaviour
    # is run in tests/test_dockvault_renewal_hook.py.
    assert "/opt/vault/.env" not in hook and "docker-compose" not in hook and "docker compose" not in hook


def test_engine_is_remapped_detects_rootless_and_userns():
    class _R:
        def __init__(self, out):
            self.stdout, self.returncode = out, 0
    assert dv._engine_is_remapped(run=lambda *a, **k: _R("name=seccomp,rootless")) is True   # rootless
    assert dv._engine_is_remapped(run=lambda *a, **k: _R("name=userns")) is True             # userns-remap
    assert dv._engine_is_remapped(run=lambda *a, **k: _R("name=seccomp")) is False           # plain rootful
    assert dv._engine_is_remapped(run=lambda *a, **k: (_ for _ in ()).throw(OSError())) is False


def test_parse_subuid_base():
    txt = "root:0:65536\ndockremap:100000:65536\nlow:500:65536\n"
    assert dv.parse_subuid_base(txt, "dockremap") == 100000
    assert dv.parse_subuid_base(txt, "low") is None                    # base < 1000 (system uid) rejected
    assert dv.parse_subuid_base(txt, "missing") is None
    assert dv.parse_subuid_base("", "dockremap") is None


def test_port_free():
    import socket
    # Another process may take a port in the moment after it is freed (test runs share the machine's ports), so a
    # port that does not read as free once freed is tried again with another, up to five: one that never does fails.
    for _attempt in range(5):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        port = s.getsockname()[1]
        try:
            assert dv.port_free(port, "127.0.0.1") is False            # bound -> busy
        finally:
            s.close()
        if dv.port_free(port, "127.0.0.1") is True:                     # freed -> free
            break
    else:
        pytest.fail("five ports freed here never read as free")
    assert dv.port_free(99999) is False and dv.port_free(-1) is False  # out-of-range -> not bindable (no crash)


def test_port_or_clamps():
    assert dv._port_or("8443", 443) == 8443
    assert dv._port_or("99999", 443) == 443    # out of range -> default
    assert dv._port_or("-1", 443) == 443
    assert dv._port_or("bad", 443) == 443       # non-numeric -> default
    assert dv._port_or(None, 2322) == 2322


def test_cert_mode_parser():
    parser = dv.build_parser()
    ns = parser.parse_args(["setup", "--cert-mode", "byo", "--cert-path", "c.pem", "--key-path", "k.pem"])
    assert ns.cert_mode == "byo" and ns.cert_path == "c.pem" and ns.key_path == "k.pem"
    assert parser.parse_args(["setup", "--cert-mode", "letsencrypt", "--le-email", "a@b.com"]).le_email == "a@b.com"


def _mkpair(dirpath, cn="localhost"):
    dirpath.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "1", "-nodes",
         "-keyout", str(dirpath / "k.pem"), "-out", str(dirpath / "c.pem"), "-subj", "/CN=%s" % cn],
        capture_output=True, text=True, timeout=60,
        env=dict(os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*"))
    assert r.returncode == 0, r.stderr
    return dirpath / "c.pem", dirpath / "k.pem"


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs host openssl to make a test cert pair")
def test_byo_install_validates_and_copies(tmp_path):
    cert, key = _mkpair(tmp_path / "src")
    dest = tmp_path / "certs"
    ok, msg = dv.install_byo_cert(str(dest), str(cert), str(key))
    assert ok, msg
    assert (dest / "cert.pem").exists() and (dest / "key.pem").exists()
    assert dv.cert_key_match(str(dest / "cert.pem"), str(dest / "key.pem")) is True
    # a passphrase-encrypted key is rejected up front
    enc = tmp_path / "src" / "enc.pem"
    enc.write_text("-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n-----END ENCRYPTED PRIVATE KEY-----\n")
    bad, badmsg = dv.install_byo_cert(str(tmp_path / "d2"), str(cert), str(enc))
    assert not bad and "passphrase" in badmsg
    # a MISMATCHED pair (a different key) is rejected
    _, key2 = _mkpair(tmp_path / "other", cn="other")
    mm, mmmsg = dv.install_byo_cert(str(tmp_path / "d3"), str(cert), str(key2))
    assert not mm and "not a matching pair" in mmmsg


def test_prompt_free_port_loops_until_free():
    pal = dv.Palette(False)
    # ask returns a busy port then a free one; free_fn: only 8443 is free -> loops to 8443
    answers = iter(["443", "8443"])
    assert dv.prompt_free_port(pal, "Web", 443,
                               ask_fn=lambda prompt, p, default=None: next(answers),
                               free_fn=lambda port: port == 8443) == 8443
    # a non-numeric answer is re-prompted, then accepted
    answers2 = iter(["notaport", "0", "9000"])   # non-int, out-of-range, then valid
    assert dv.prompt_free_port(pal, "Web", 443,
                               ask_fn=lambda prompt, p, default=None: next(answers2),
                               free_fn=lambda port: True) == 9000


def test_prompt_free_port_breaks_on_repeat_non_tty():
    # a non-TTY stdin returns the same default every time -> must NOT loop forever.
    pal = dv.Palette(False)
    calls = {"n": 0}
    def always_default(prompt, p, default=None):
        calls["n"] += 1
        assert calls["n"] < 10, "prompt_free_port looped instead of breaking on a repeated answer"
        return "443"
    # 443 is 'busy' -> it re-prompts once, gets 443 again, then gives up and returns it.
    assert dv.prompt_free_port(pal, "Web", 443,
                               ask_fn=always_default, free_fn=lambda port: False) == 443
    assert calls["n"] == 2


def test_build_env_lines_writes_ports_only_when_nondefault():
    base = {
        "server_name": "localhost", "encryption_key": dv.gen_fernet_key(),
        "jwt_secret_key": dv.gen_hex(32), "vault_db_password": dv.gen_hex(16),
        "redis_password": dv.gen_hex(24), "admin_username": "admin",
        "admin_email": "a@example.com", "admin_password": "Strong-Pass-1234", "compose_profiles": "combined",
    }
    # defaults -> no port lines (the compose defaults 443/2322 apply)
    env = dv.parse_env("\n".join(dv.build_env_lines(dict(base, web_host_port=443, run_sftp=False, sftp_host_port=2322))))
    assert "WEB_HOST_PORT" not in env and "SFTP_HOST_PORT" not in env
    # non-default web port + SFTP on with a non-default sftp port -> both written
    env2 = dv.parse_env("\n".join(dv.build_env_lines(dict(base, web_host_port=8443, run_sftp=True, sftp_host_port=2200))))
    assert env2["WEB_HOST_PORT"] == "8443" and env2["SFTP_HOST_PORT"] == "2200"
    # a non-default sftp port is ignored when SFTP is off (combined mode)
    env3 = dv.parse_env("\n".join(dv.build_env_lines(dict(base, web_host_port=443, run_sftp=False, sftp_host_port=2200))))
    assert "SFTP_HOST_PORT" not in env3
    # split mode always runs the SFTP container -> a non-default SFTP port IS written even with run_sftp off
    env4 = dv.parse_env("\n".join(dv.build_env_lines(dict(
        base, compose_profiles="split", web_host_port=443, run_sftp=False, sftp_host_port=2200))))
    assert env4["SFTP_HOST_PORT"] == "2200"


def test_build_env_lines_writes_sftp_staging_size_only_when_nondefault():
    base = {
        "server_name": "localhost", "encryption_key": dv.gen_fernet_key(),
        "jwt_secret_key": dv.gen_hex(32), "vault_db_password": dv.gen_hex(16),
        "redis_password": dv.gen_hex(24), "admin_username": "admin",
        "admin_email": "a@example.com", "admin_password": "Strong-Pass-1234", "compose_profiles": "combined",
    }
    # SFTP on, default staging size -> not written (the compose/app default 512 applies)
    env = dv.parse_env("\n".join(dv.build_env_lines(dict(base, run_sftp=True, sftp_staging_tmpfs_mb=512))))
    assert "SFTP_STAGING_TMPFS_MB" not in env
    # SFTP on, unset -> not written
    env_unset = dv.parse_env("\n".join(dv.build_env_lines(dict(base, run_sftp=True, sftp_staging_tmpfs_mb=None))))
    assert "SFTP_STAGING_TMPFS_MB" not in env_unset
    # SFTP on, non-default -> written
    env2 = dv.parse_env("\n".join(dv.build_env_lines(dict(base, run_sftp=True, sftp_staging_tmpfs_mb=1024))))
    assert env2["SFTP_STAGING_TMPFS_MB"] == "1024"
    # a non-default staging size is ignored when SFTP is off (combined mode)
    env3 = dv.parse_env("\n".join(dv.build_env_lines(dict(base, run_sftp=False, sftp_staging_tmpfs_mb=1024))))
    assert "SFTP_STAGING_TMPFS_MB" not in env3
    # split mode always runs the SFTP container -> a non-default staging size IS written even with run_sftp off
    env4 = dv.parse_env("\n".join(dv.build_env_lines(dict(
        base, compose_profiles="split", run_sftp=False, sftp_staging_tmpfs_mb=768))))
    assert env4["SFTP_STAGING_TMPFS_MB"] == "768"


def test_gen_deployment_id_is_short_hex():
    ids = {dv.gen_deployment_id() for _ in range(25)}
    assert all(len(i) == 8 and all(c in "0123456789abcdef" for c in i) for i in ids)
    assert len(ids) > 1, "deployment ids must vary, not be constant"


def test_build_env_lines_writes_deployment_id():
    base = {
        "server_name": "localhost", "encryption_key": dv.gen_fernet_key(),
        "jwt_secret_key": dv.gen_hex(32), "vault_db_password": dv.gen_hex(16),
        "redis_password": dv.gen_hex(24), "admin_username": "admin",
        "admin_email": "a@example.com", "admin_password": "Strong-Pass-1234", "compose_profiles": "combined",
    }
    env = dv.parse_env("\n".join(dv.build_env_lines(dict(base, deployment_id="deadbeef"))))
    assert env["DEPLOYMENT_ID"] == "deadbeef"
    # no id -> no line (the compose ${DEPLOYMENT_ID:-default} fallback applies)
    env2 = dv.parse_env("\n".join(dv.build_env_lines(base)))
    assert "DEPLOYMENT_ID" not in env2


def test_parse_and_group_volumes():
    out = ("dockvault-vault_vault_pg_data\tpg\tabc123\n"
           "dockvault-vault_vault_storage\tstorage\tabc123\n"
           "otherproj_vault_keys\tkeys\tzzz999\n"
           "\n"                       # blank line -> skipped
           "novol\t\t\n")            # empty role -> None, empty bundle -> 'default'
    recs = dv.parse_volume_ls(out)
    assert len(recs) == 4
    assert recs[0] == {"name": "dockvault-vault_vault_pg_data", "role": "pg", "bundle": "abc123"}
    assert recs[3]["role"] is None and recs[3]["bundle"] == "default"
    groups = dict(dv.group_volumes_by_bundle(recs))
    assert set(groups) == {"abc123", "zzz999", "default"}
    assert [r["name"] for r in groups["abc123"]] == [
        "dockvault-vault_vault_pg_data", "dockvault-vault_vault_storage"]


def test_list_managed_volumes_parses_and_fails_soft():
    def ok_run(cmd, **kw):
        assert "label=com.dockvault.managed=true" in cmd
        return _Proc(0, "v_pg\tpg\tb1\nv_st\tstorage\tb1\n")
    recs = dv.list_managed_volumes(run=ok_run)
    assert [(r["role"], r["bundle"]) for r in recs] == [("pg", "b1"), ("storage", "b1")]
    # docker missing / query failure -> [] (best-effort read, never raises)
    assert dv.list_managed_volumes(run=lambda *a, **k: (_ for _ in ()).throw(OSError("no docker"))) == []
    assert dv.list_managed_volumes(run=lambda *a, **k: _Proc(1, "")) == []


def test_list_legacy_volumes_only_unlabelled_wellknown():
    def run(cmd, **kw):
        return _Proc(0,
            "dockvault-vault_vault_pg_data\t\n"      # legacy (unlabelled) -> included
            "dockvault-vault_vault_storage\ttrue\n"   # already managed -> excluded
            "dockvault-vault_vault_keys\t\n"          # legacy -> included
            "someones_other_volume\t\n"               # not a well-known name -> excluded
            "dockvault-vault_vault_logs\t\n"
            "dockvault-vault_vault_brand\t\n")
    legacy = dv.list_legacy_volumes(run=run)
    assert legacy == sorted([
        "dockvault-vault_vault_pg_data", "dockvault-vault_vault_keys",
        "dockvault-vault_vault_logs", "dockvault-vault_vault_brand"])
    # fail-soft parity with list_managed_volumes: docker missing / nonzero -> [] (never raises)
    assert dv.list_legacy_volumes(run=lambda *a, **k: (_ for _ in ()).throw(OSError("no docker"))) == []
    assert dv.list_legacy_volumes(run=lambda *a, **k: _Proc(1, "")) == []


@pytest.mark.docker
def test_list_managed_volumes_live_roundtrip():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    names = {"pg": "dvmanaged_pg", "storage": "dvmanaged_storage"}
    try:
        try:
            for role, name in names.items():
                subprocess.run(["docker", "volume", "create",
                                "--label", "com.dockvault.managed=true",
                                "--label", "com.dockvault.role=%s" % role,
                                "--label", "com.dockvault.bundle=dvmanagedbundle", name],
                               check=True, capture_output=True, timeout=30)
        except subprocess.TimeoutExpired as exc:
            pytest.fail("the command did not finish within %s s" % exc.timeout)
        except (subprocess.SubprocessError, OSError) as exc:   # binary present but daemon down -> skip, not error
            pytest.skip("docker daemon unavailable: %s" % exc)
        recs = [r for r in dv.list_managed_volumes() if r["bundle"] == "dvmanagedbundle"]
        assert {r["role"] for r in recs} == {"pg", "storage"}
        groups = dict(dv.group_volumes_by_bundle(recs))
        assert "dvmanagedbundle" in groups and len(groups["dvmanagedbundle"]) == 2
    finally:
        for name in names.values():
            subprocess.run(["docker", "volume", "rm", "-f", name], capture_output=True, timeout=30)


# --- secret<->volume guardrail ------------------------------------------------------------
def test_classify_pg_probe():
    assert dv.classify_pg_probe(0, "") == "ok"
    assert dv.classify_pg_probe(2, 'FATAL:  password authentication failed for user "sftp_user"') == "mismatch"
    assert dv.classify_pg_probe(1, "FATAL: 28P01") == "mismatch"
    assert dv.classify_pg_probe(1, "could not connect to server") == "ambiguous"     # fail-closed
    assert dv.classify_pg_probe(1, "") == "ambiguous"


def test_db_guard_decision():
    assert dv.db_guard_decision(False, "ambiguous") == "proceed"   # fresh volume always proceeds
    assert dv.db_guard_decision(True, "ok") == "proceed"
    assert dv.db_guard_decision(True, "mismatch") == "refuse"
    assert dv.db_guard_decision(True, "ambiguous") == "refuse"     # fail-closed


def test_fernet_key_looks_valid():
    assert dv.fernet_key_looks_valid(dv.gen_fernet_key()) is True
    assert dv.fernet_key_looks_valid("abc") is False               # too short
    assert dv.fernet_key_looks_valid("") is False
    assert dv.fernet_key_looks_valid("!!!not base64!!!") is False


def test_volume_exists_best_effort():
    assert dv.volume_exists("x", run=lambda *a, **k: _Proc(0, "")) is True
    assert dv.volume_exists("x", run=lambda *a, **k: _Proc(1, "", "no such volume")) is False
    assert dv.volume_exists("x", run=lambda *a, **k: (_ for _ in ()).throw(OSError("boom"))) is False


def test_probe_pg_password_passes_secret_by_env_not_argv():
    def run(cmd, **kw):
        if "hostname" in cmd:
            return _Proc(0, "10.1.2.3\n")
        # the psql probe: the password must NOT be on argv, must be in env, and must target the
        # container network IP (not 127.0.0.1 / the socket, which postgres trusts without a password).
        assert "SUPERSECRET" not in " ".join(cmd), "password must never appear on the psql argv"
        assert kw.get("env", {}).get("PGPASSWORD") == "SUPERSECRET", "password must be passed via env"
        assert "-h" in cmd and "10.1.2.3" in cmd, "must probe the container network IP"
        return _Proc(0, "1\n")
    assert dv.probe_pg_password("vault-db", "sftp_user", "sftp_db", "SUPERSECRET", run=run) == "ok"

    def run_fail(cmd, **kw):
        if "hostname" in cmd:
            return _Proc(0, "10.1.2.3\n")
        return _Proc(2, "", 'FATAL:  password authentication failed for user "sftp_user"')
    assert dv.probe_pg_password("vault-db", "sftp_user", "sftp_db", "x", run=run_fail) == "mismatch"
    # fail-closed on lookup failure / docker error
    assert dv.probe_pg_password("vault-db", "sftp_user", "sftp_db", "x",
                                run=lambda *a, **k: _Proc(1, "")) == "ambiguous"
    assert dv.probe_pg_password("vault-db", "sftp_user", "sftp_db", "x",
                                run=lambda *a, **k: (_ for _ in ()).throw(OSError("no docker"))) == "ambiguous"


# The coupling-stamp hooks, stubbed OUT: these tests exercise the authoritative live-probe path.
# (The stamp fast path has its own tests below.)
_NO_STAMP = dict(marker_fn=lambda vol: None, stamp_fn=lambda vol, env: True)


def _guard_tool():
    return dv.DockVault(dv.Palette(False), root=os.path.join("/", "nonexistent-dockvault-root"))


def test_guard_db_secret_fresh_volume_proceeds_without_probing():
    started = {"n": 0}
    ok = _guard_tool()._guard_db_secret(
        {"ENCRYPTION_KEY": dv.gen_fernet_key(), "VAULT_DB_PASSWORD": "x"},
        exists_fn=lambda v: False,
        start_fn=lambda: started.__setitem__("n", started["n"] + 1) or True,
        wait_fn=lambda: True, probe_fn=lambda *a: "ok", stop_fn=lambda: None, **_NO_STAMP)
    assert ok is True and started["n"] == 0, "a fresh volume must proceed without starting/probing the db"


def test_guard_db_secret_match_proceeds():
    ok = _guard_tool()._guard_db_secret(
        {"ENCRYPTION_KEY": dv.gen_fernet_key(), "VAULT_DB_PASSWORD": "x"},
        exists_fn=lambda v: True, start_fn=lambda: True, wait_fn=lambda: True,
        probe_fn=lambda *a: "ok", stop_fn=lambda: None, **_NO_STAMP)
    assert ok is True


def test_guard_db_secret_mismatch_refuses_without_leaking_secret(capsys):
    stopped = {"n": 0}
    ok = _guard_tool()._guard_db_secret(
        {"ENCRYPTION_KEY": dv.gen_fernet_key(), "VAULT_DB_PASSWORD": "TOPSECRETPW_42"},
        exists_fn=lambda v: True, start_fn=lambda: True, wait_fn=lambda: True,
        probe_fn=lambda *a: "mismatch", stop_fn=lambda: stopped.__setitem__("n", stopped["n"] + 1), **_NO_STAMP)
    out = capsys.readouterr().out
    assert ok is False
    assert "TOPSECRETPW_42" not in out, "the diagnosis must NEVER print the secret value"
    assert "dockvault.py reset" in out and "Restore" in out, "both recovery paths must be shown"
    assert "password authentication failed" in out
    assert stopped["n"] == 1, "the probe's db must be stopped on refusal"


def test_guard_db_secret_invalid_encryption_key_refuses_before_starting_db(capsys):
    started = {"n": 0}
    ok = _guard_tool()._guard_db_secret(
        {"ENCRYPTION_KEY": "not-a-fernet-key", "VAULT_DB_PASSWORD": "x"},
        exists_fn=lambda v: True,
        start_fn=lambda: started.__setitem__("n", started["n"] + 1) or True,
        wait_fn=lambda: True, probe_fn=lambda *a: "ok", stop_fn=lambda: None, **_NO_STAMP)
    out = capsys.readouterr().out
    assert ok is False and started["n"] == 0, "an invalid ENCRYPTION_KEY must be rejected before starting the db"
    assert "ENCRYPTION_KEY" in out


def test_guard_db_secret_ambiguous_when_db_never_ready(capsys):
    ok = _guard_tool()._guard_db_secret(
        {"ENCRYPTION_KEY": dv.gen_fernet_key(), "VAULT_DB_PASSWORD": "x"},
        exists_fn=lambda v: True, start_fn=lambda: True, wait_fn=lambda: False,   # never ready
        probe_fn=lambda *a: "ok", stop_fn=lambda: None, **_NO_STAMP)
    out = capsys.readouterr().out
    assert ok is False and "did not become reachable" in out          # fail-closed on ambiguity


def test_container_running_reads_docker_inspect():
    assert dv.container_running("vault-db", run=lambda *a, **k: _Proc(0, "true\n")) is True
    assert dv.container_running("vault-db", run=lambda *a, **k: _Proc(0, "false\n")) is False
    assert dv.container_running("vault-db", run=lambda *a, **k: _Proc(1, "", "No such object")) is False
    assert dv.container_running(
        "vault-db", run=lambda *a, **k: (_ for _ in ()).throw(OSError("no docker"))) is False


def _raises(exc):
    def run(*a, **k):
        raise exc
    return run


@pytest.mark.parametrize("run, paused", [
    (lambda *a, **k: _Proc(0, "true\n"), True),
    (lambda *a, **k: _Proc(0, "false\n"), False),
    # Docker cannot tell: never "running", which would count a resume it could not confirm as done.
    (lambda *a, **k: _Proc(1, "", "Error: No such object: vault-db"), None),
    (lambda *a, **k: _Proc(1, "false\n"), None),
    (lambda *a, **k: _Proc(0, "running\n"), None),
    (lambda *a, **k: _Proc(0, ""), None),
    (_raises(OSError("no docker")), None),
    (_raises(subprocess.TimeoutExpired(["docker"], 20)), None),
], ids=["paused", "running", "no-such-container", "did-not-answer-0", "another-answer", "no-answer",
        "could-not-run", "timed-out"])
def test_container_paused_says_none_whenever_docker_cannot_tell(run, paused):
    assert dv.container_paused("vault-db", run=run) is paused


def test_container_mounts_lists_named_volumes_and_fails_soft():
    assert dv.container_mounts(
        "vault-db", run=lambda *a, **k: _Proc(0, "dockvault-vault_vault_pg_data \n")
    ) == ["dockvault-vault_vault_pg_data"]
    assert dv.container_mounts("vault-db", run=lambda *a, **k: _Proc(0, "  \n")) == []
    # None = "could not ask", which callers must not read as "mounts nothing".
    assert dv.container_mounts("vault-db", run=lambda *a, **k: _Proc(1, "", "no such object")) is None
    assert dv.container_mounts(
        "vault-db", run=lambda *a, **k: (_ for _ in ()).throw(OSError("no docker"))) is None


def test_secret_probe_leaves_an_already_running_database_alone(monkeypatch):
    """The probe may only touch a database it started itself.

    The composes pin `container_name: vault-db` globally, so `compose stop vault-db` acts on
    whatever vault-db is on the host — including a LIVE deployment's. Stopping that took a running
    deployment's database down, and if the guard then refused, left it down. `up -d` is no better:
    under a different .env compose RECREATES the container and knocks the running app off its
    connection. A running database gets probed exactly as it stands.
    """
    tool = _guard_tool()
    calls = []
    monkeypatch.setattr(dv.DockVault, "_run_dc",
                        lambda self, *a, **k: calls.append(a) or _Proc(0))

    monkeypatch.setattr(dv, "container_running", lambda name: True)     # a live deployment
    assert tool._start_db_only() is True, "an already-running database counts as started"
    tool._stop_db_only()
    assert calls == [], \
        "the probe ran compose against a database that was already running - that is someone's " \
        f"deployment: {calls}"

    calls.clear()
    monkeypatch.setattr(dv, "container_running", lambda name: False)    # nothing was running
    tool._start_db_only()
    tool._stop_db_only()
    assert ("stop", "vault-db") in calls, "a probe-started database must still be cleaned up"


def test_refused_guard_does_not_stop_a_live_deployments_database(monkeypatch):
    """End to end through the real _start_db_only/_stop_db_only: a REFUSAL on a running deployment
    must leave the deployment running. This is the state an operator re-running setup lands in."""
    tool = _guard_tool()
    calls = []
    monkeypatch.setattr(dv.DockVault, "_run_dc",
                        lambda self, *a, **k: calls.append(a) or _Proc(0))
    monkeypatch.setattr(dv, "container_running", lambda name: True)
    # Stubbed, not left to the host: whether a real vault-db is running here, and what it mounts,
    # must not decide what this asserts.
    monkeypatch.setattr(dv, "container_mounts", lambda name: ["dockvault-vault_vault_pg_data"])
    ok = tool._guard_db_secret(
        {"ENCRYPTION_KEY": dv.gen_fernet_key(), "VAULT_DB_PASSWORD": "x"},
        exists_fn=lambda v: True, wait_fn=lambda: True,     # real start_fn / stop_fn on purpose
        probe_fn=lambda *a: "mismatch", **_NO_STAMP)
    assert ok is False, "a mismatched .env must still be refused"
    assert not any(a[0] == "stop" for a in calls), \
        "the refused setup stopped the running deployment's database"


def test_probe_refuses_a_running_database_serving_a_different_volume_set(monkeypatch, capsys):
    """Leaving a running database alone must not mean probing the WRONG one.

    `container_name: vault-db` is pinned globally while the volume name varies with
    VAULT_VOLUME_PREFIX, so on a host with two sets the running container can be serving someone
    else's data. Recreating it to force the two together is exactly what must not happen here, so
    a divergence has to fail closed instead of answering a question about the wrong volume.
    """
    tool = _guard_tool()
    calls = []
    monkeypatch.setattr(dv.DockVault, "_run_dc", lambda self, *a, **k: calls.append(a) or _Proc(0))
    monkeypatch.setattr(dv, "container_running", lambda name: True)
    monkeypatch.setattr(dv, "container_mounts", lambda name: ["dockvault-vault-OTHER_vault_pg_data"])

    probes = []
    result = tool._verify_env_against_volume(
        {"ENCRYPTION_KEY": dv.gen_fernet_key(), "VAULT_DB_PASSWORD": "x"},
        "dockvault-vault_vault_pg_data",
        (tool._start_db_only, lambda: True, lambda *a: probes.append(1) or "ok",
         tool._stop_db_only, lambda vol: None, lambda vol, env: True))

    assert result == "ambiguous", "a database serving another set must not answer for this one"
    assert probes == [], "the probe authenticated against another volume set's database"
    assert not any(a[0] == "stop" for a in calls), "and it must not stop that deployment either"
    assert "another volume set" in capsys.readouterr().out

    # The single-set case — same container, the volume actually being guarded — still probes.
    monkeypatch.setattr(dv, "container_mounts", lambda name: ["dockvault-vault_vault_pg_data"])
    assert tool._verify_env_against_volume(
        {"ENCRYPTION_KEY": dv.gen_fernet_key(), "VAULT_DB_PASSWORD": "x"},
        "dockvault-vault_vault_pg_data",
        (tool._start_db_only, lambda: True, lambda *a: probes.append(1) or "ok",
         tool._stop_db_only, lambda vol: None, lambda vol, env: True)) == "ok"
    assert probes == [1]


def test_probe_refuses_when_running_database_volume_cannot_be_inspected(monkeypatch, capsys):
    """Docker must identify a running database's volume before it can answer for that volume.

    A transient inspect failure cannot safely be read as the ordinary single-set case: the fixed
    container name can belong to another set, and an "ok" probe would stamp the wrong volume.
    """
    tool = _guard_tool()
    calls = []
    monkeypatch.setattr(dv.DockVault, "_run_dc", lambda self, *a, **k: calls.append(a) or _Proc(0))
    monkeypatch.setattr(dv, "container_running", lambda name: True)
    monkeypatch.setattr(dv, "container_mounts", lambda name: None)

    probes = []
    result = tool._verify_env_against_volume(
        {"ENCRYPTION_KEY": dv.gen_fernet_key(), "VAULT_DB_PASSWORD": "x"},
        "dockvault-vault_vault_pg_data",
        (tool._start_db_only, lambda: True, lambda *a: probes.append(1) or "ok",
         tool._stop_db_only, lambda vol: None, lambda vol, env: True))

    assert result == "ambiguous", "unknown mount ownership must fail closed"
    assert probes == [], "the probe authenticated against a database whose volume was unknown"
    assert not any(a[0] == "stop" for a in calls), "and it must not stop that deployment either"
    assert "Could not inspect" in capsys.readouterr().out


def test_containers_publishing_parses_names_and_fails_soft():
    assert dv.containers_publishing(
        443, run=lambda *a, **k: _Proc(0, "vault\nvault-sftp\n")) == ["vault", "vault-sftp"]
    assert dv.containers_publishing(443, run=lambda *a, **k: _Proc(0, "\n")) == []
    # "could not ask" must be distinguishable from "nothing there", or a real conflict gets hidden.
    assert dv.containers_publishing(443, run=lambda *a, **k: _Proc(1, "", "boom")) is None
    assert dv.containers_publishing(
        443, run=lambda *a, **k: (_ for _ in ()).throw(OSError("no docker"))) is None


def test_port_preflight_ignores_the_deployments_own_container():
    """A re-run over a live deployment finds its own container on the web port — the one compose is
    about to recreate there. Warning about that sends the operator hunting for nothing; warning
    about anything else is still correct."""
    tool = _guard_tool()
    assert tool._port_is_ours(8443, ps_fn=lambda p: ["vault"]) is True         # combined
    assert tool._port_is_ours(8443, ps_fn=lambda p: ["vault-api"]) is True     # split
    assert tool._port_is_ours(8443, ps_fn=lambda p: ["nginx"]) is False        # a real conflict
    assert tool._port_is_ours(8443, ps_fn=lambda p: ["vault", "nginx"]) is False
    assert tool._port_is_ours(8443, ps_fn=lambda p: []) is False               # not docker's at all
    assert tool._port_is_ours(8443, ps_fn=lambda p: None) is False             # unknown -> still warn


def _reusable_env_cfg():
    # INTERNAL_TLS off: these tests are about how the image is found, built and started, with Docker answering every
    # command with nothing. With it on, each start also runs the certificate maker, which needs an answer: those
    # starts are in test_dockvault_internal_tls.py.
    return {
        "server_name": "localhost", "encryption_key": dv.gen_fernet_key(),
        "jwt_secret_key": dv.gen_hex(32), "vault_db_password": dv.gen_hex(16),
        "redis_password": dv.gen_hex(24), "admin_username": "admin",
        "admin_email": "a@example.com", "admin_password": "Strong-Pass-1234", "compose_profiles": "combined",
        "internal_tls": "off",
    }


def test_setup_stops_and_does_not_start_when_guard_refuses(tmp_path, monkeypatch):
    # The guard->STOP wiring runs only on a REAL start (after the --no-start early return), so drive
    # setup() directly with a reusable .env and the guard forced to refuse: setup must raise
    # SystemExit(1) and NEVER start the stack (the core footgun-closing behaviour).
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "_cert_pair_present", lambda *a, **k: True)       # skip cert generation
    monkeypatch.setattr(dv, "apply_cert_owner", lambda *a, **k: (True, ""))    # no real chown/icacls
    monkeypatch.setattr(dv, "cert_readable_by_app_uid", lambda *a, **k: True)  # no real docker probe
    started = []
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: started.append(1) or True)
    monkeypatch.setattr(tool, "_guard_db_secret", lambda env, **k: False)      # guard refuses
    with pytest.raises(SystemExit) as exc:
        tool.setup(argparse.Namespace(no_start=False, non_interactive=True))
    assert exc.value.code == 1
    assert started == [], "setup MUST NOT start the stack when the secret guard refuses"


def test_setup_refreshes_profile_and_ports_after_guard_replaces_env(tmp_path, monkeypatch):
    initial = _reusable_env_cfg()
    initial.update({"web_host_port": 8443, "sftp_host_port": 2222})
    replacement = _reusable_env_cfg()
    replacement.update({
        "server_name": "replacement.example.com",
        "compose_profiles": "sftp",
        "run_sftp": False,
        "web_host_port": 9443,
        "sftp_host_port": 3322,
    })
    env_path = tmp_path / ".env"
    env_path.write_text("\n".join(dv.build_env_lines(initial)) + "\n", encoding="utf-8")
    replacement_text = "\n".join(dv.build_env_lines(replacement)) + "\n"
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))

    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "_cert_pair_present", lambda *a, **k: True)
    monkeypatch.setattr(dv, "apply_cert_owner", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "cert_readable_by_app_uid", lambda *a, **k: True)
    monkeypatch.setattr(dv, "port_free", lambda *a, **k: True)

    def replace_env(_env, **kwargs):
        assert kwargs["interactive"] is True
        env_path.write_text(replacement_text, encoding="utf-8")
        return True

    monkeypatch.setattr(tool, "_guard_db_secret", replace_env)
    starts = []
    health_profiles = []
    summaries = []
    monkeypatch.setattr(
        tool,
        "_start_secure_stack",
        lambda: starts.append(dv.parse_env(env_path.read_text(encoding="utf-8"))) or True,
    )
    monkeypatch.setattr(
        tool,
        "_wait_secure_healthy",
        lambda profile: health_profiles.append(profile) or True,
    )
    monkeypatch.setattr(
        tool,
        "_print_setup_summary",
        lambda summary, healthy, logs_shown=False: summaries.append(dict(summary)),
    )

    tool.setup(argparse.Namespace(no_start=False, non_interactive=False))

    assert starts[0]["COMPOSE_PROFILES"] == "split"
    assert health_profiles == ["split"]
    assert summaries == [{
        "server_name": "replacement.example.com",
        "admin_username": "admin",
        "compose_profiles": "split",
        "run_sftp": True,
        "web_host_port": 9443,
        "sftp_host_port": 3322,
        # the replaced .env's first ALLOWED_HOSTS entry, the address the summary gives first
        "open_at": "https://replacement.example.com:9443",
        "admin_password": None,
    }]


def test_setup_proceeds_to_start_when_guard_passes(tmp_path, monkeypatch):
    # Mirror: when the guard passes, setup proceeds to start the stack.
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "_cert_pair_present", lambda *a, **k: True)
    monkeypatch.setattr(dv, "apply_cert_owner", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "cert_readable_by_app_uid", lambda *a, **k: True)  # no real docker probe
    monkeypatch.setattr(tool, "_guard_db_secret", lambda env, **k: True)       # guard passes
    started = []
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: started.append(1) or True)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    tool.setup(argparse.Namespace(no_start=False, non_interactive=True))
    assert started == [1], "setup must start the stack when the guard passes"


def test_flush_stdin_is_safe():
    assert dv.flush_stdin() is None            # non-TTY under pytest -> no-op, never raises


def _ask_seq(*answers):
    """Build an `ask` stand-in that returns the given answers in order (for a menu-loop test)."""
    it = iter(answers)
    return lambda *a, **k: next(it)


def test_existing_volume_menu_new_set_keeps_data(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    old = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "ask", _ask_seq("3"))               # "deploy a NEW set under a fresh name"
    assert tool._guard_db_secret(old, interactive=True, exists_fn=lambda v: True, **_NO_STAMP) is True
    new = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert new["VAULT_VOLUME_PREFIX"].startswith("dockvault-vault-")   # fresh named set (old data untouched)
    assert new["ENCRYPTION_KEY"] != old["ENCRYPTION_KEY"]              # fresh secrets
    assert (tmp_path / ".env.dockvault-vault").exists()               # previous set's .env archived aside


def test_existing_volume_menu_verify_probes_only_on_choice(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    probes = []
    hooks = dict(exists_fn=lambda v: True, start_fn=lambda: True, wait_fn=lambda: True,
                 probe_fn=lambda *a: probes.append(1) or "ok", stop_fn=lambda: None)
    monkeypatch.setattr(dv, "ask", _ask_seq("1"))               # verify -> ok -> proceed
    assert tool._guard_db_secret(env, interactive=True, **hooks, **_NO_STAMP) is True and probes == [1]
    probes.clear()
    monkeypatch.setattr(dv, "ask", _ask_seq("5"))               # cancel -> never probes
    assert tool._guard_db_secret(env, interactive=True, **hooks, **_NO_STAMP) is False and probes == []


def test_existing_volume_menu_verify_mismatch_loops_then_cancel(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "ask", _ask_seq("1", "5"))          # verify -> mismatch -> BACK to menu -> cancel
    assert tool._guard_db_secret(env, interactive=True, exists_fn=lambda v: True,
                                 start_fn=lambda: True, wait_fn=lambda: True, probe_fn=lambda *a: "mismatch",
                                 stop_fn=lambda: None, **_NO_STAMP) is False


def test_existing_volume_menu_destroy(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: calls.append(cmd) or _Proc(0, ""))
    monkeypatch.setattr(dv, "confirm", lambda *a, **k: True)    # confirm the destructive down -v
    monkeypatch.setattr(dv, "ask", _ask_seq("4"))
    assert tool._guard_db_secret(env, interactive=True, exists_fn=lambda v: True, **_NO_STAMP) is True
    assert any(("down" in c and "-v" in c) for c in calls), "destroy must run down -v"
    # declining loops back to the menu (then cancel); no down -v runs
    calls.clear()
    monkeypatch.setattr(dv, "confirm", lambda *a, **k: False)
    monkeypatch.setattr(dv, "ask", _ask_seq("4", "5"))
    assert tool._guard_db_secret(env, interactive=True, exists_fn=lambda v: True, **_NO_STAMP) is False
    assert not any("down" in c for c in calls), "a declined destroy must not run down -v"


def test_existing_volume_menu_point_at_env(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    other = dict(_reusable_env_cfg())
    src = tmp_path / "saved.env"
    src.write_text("\n".join(dv.build_env_lines(other)) + "\n", encoding="utf-8")
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "ask", _ask_seq("2", str(src)))     # option 2, then the path to try
    assert tool._guard_db_secret(env, interactive=True, exists_fn=lambda v: True,
                                 start_fn=lambda: True, wait_fn=lambda: True, probe_fn=lambda *a: "ok",
                                 stop_fn=lambda: None, **_NO_STAMP) is True
    installed = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert installed["ENCRYPTION_KEY"] == other["encryption_key"]     # the supplied .env was installed


def test_guard_interactive_routes_to_menu_not_autoprobe(tmp_path, monkeypatch):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    env = {"ENCRYPTION_KEY": dv.gen_fernet_key(), "VAULT_DB_PASSWORD": "x"}
    called = []
    monkeypatch.setattr(tool, "_resolve_existing_volume",
                        lambda e, vol, hooks, env_is_fresh=False: called.append(1) or True)
    # interactive + existing volume -> the menu (nothing probes automatically)
    assert tool._guard_db_secret(env, interactive=True, exists_fn=lambda v: True, **_NO_STAMP) is True and called == [1]
    # non-interactive -> auto-verify directly, NO menu
    called.clear()
    ok = tool._guard_db_secret(env, interactive=False, exists_fn=lambda v: True,
                               start_fn=lambda: True, wait_fn=lambda: True, probe_fn=lambda *a: "ok",
                               stop_fn=lambda: None, **_NO_STAMP)
    assert ok is True and called == []


@pytest.mark.docker
def test_probe_pg_password_live_distinguishes_secrets():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    import time
    import uuid
    # Names of this run's own: two runs of the suite on one Docker host would otherwise share (and remove)
    # one container and volume.
    run_id = uuid.uuid4().hex[:10]
    vol, cont = "dvpgprobe_%s_pgdata" % run_id, "dvpgprobe_%s_db" % run_id
    try:
        try:
            subprocess.run(["docker", "run", "-d", "--rm", "--name", cont,
                            "-e", "POSTGRES_USER=sftp_user", "-e", "POSTGRES_PASSWORD=passA_1234",
                            "-e", "POSTGRES_DB=sftp_db", "-v", "%s:/var/lib/postgresql/data" % vol,
                            "postgres:15-alpine"], check=True, capture_output=True, timeout=90)
        except subprocess.TimeoutExpired as exc:
            pytest.fail("the command did not finish within %s s" % exc.timeout)
        except (subprocess.SubprocessError, OSError) as exc:
            pytest.skip("docker daemon/image unavailable: %s" % exc)
        # Ready the way the probe connects: over the container's own address. On its first start the image
        # runs a server on the local socket only while it creates the database, then stops it and starts the
        # real one; the socket answers during that first phase, so a check over it let the probe run into the
        # restart.
        ready = False
        for _ in range(90):
            ip = subprocess.run(["docker", "exec", cont, "hostname", "-i"],
                                capture_output=True, text=True, timeout=15)
            host = (ip.stdout or "").split()[0] if ip.returncode == 0 and (ip.stdout or "").split() else None
            if host:
                r = subprocess.run(["docker", "exec", cont, "pg_isready", "-h", host, "-U", "sftp_user",
                                    "-d", "sftp_db"], capture_output=True, text=True, timeout=15)
                if r.returncode == 0:
                    ready = True
                    break
            time.sleep(2)
        assert ready, "throwaway postgres never accepted connections on its own address"
        # the SAME scram path the app uses: correct password authenticates, wrong one is a mismatch
        assert dv.probe_pg_password(cont, "sftp_user", "sftp_db", "passA_1234") == "ok"
        assert dv.probe_pg_password(cont, "sftp_user", "sftp_db", "wrongB_9999") == "mismatch"
    finally:
        subprocess.run(["docker", "rm", "-f", cont], capture_output=True, timeout=30)
        subprocess.run(["docker", "volume", "rm", "-f", vol], capture_output=True, timeout=30)


# --- volume SETS: prefix + picker (reuse / new / repoint) + reset -------------------------
def test_volume_prefix_and_set_names():
    assert dv.volume_prefix({}) == "dockvault-vault"
    assert dv.volume_prefix({"VAULT_VOLUME_PREFIX": ""}) == "dockvault-vault"       # blank -> default
    assert dv.volume_prefix({"VAULT_VOLUME_PREFIX": "dockvault-vault-a1"}) == "dockvault-vault-a1"
    names = dv.set_volume_names("dockvault-vault-a1")
    assert names["pg"] == "dockvault-vault-a1_vault_pg_data" and names["keys"] == "dockvault-vault-a1_vault_keys"
    assert set(names) == {"pg", "storage", "keys", "logs", "brand"}


def test_volume_set_prefix_and_grouping():
    assert dv.volume_set_prefix("dockvault-vault_vault_pg_data") == "dockvault-vault"
    assert dv.volume_set_prefix("dockvault-vault-b7_vault_keys") == "dockvault-vault-b7"
    assert dv.volume_set_prefix("some_other_volume") is None
    recs = [{"name": "dockvault-vault_vault_pg_data", "role": "pg", "bundle": "default"},
            {"name": "dockvault-vault-b1_vault_pg_data", "role": "pg", "bundle": "b1"},
            {"name": "dockvault-vault-b1_vault_keys", "role": "keys", "bundle": "b1"},
            {"name": "weird_name_no_match", "role": None, "bundle": "x"}]     # unparse-able name
    grouped = dict(dv.group_volumes_by_prefix(recs))
    assert set(grouped) == {"dockvault-vault", "dockvault-vault-b1", "weird_name_no_match"}
    assert len(grouped["dockvault-vault-b1"]) == 2
    assert grouped["weird_name_no_match"][0]["name"] == "weird_name_no_match"  # not dropped, keyed raw


def test_plan_volume_action():
    assert dv.plan_volume_action("reuse")["action"] == "reuse"
    new = dv.plan_volume_action("new")
    assert new["author_env"] is True and new["fresh_secrets"] is True and new["archive_current"] is True
    rep = dv.plan_volume_action("repoint")
    assert rep["requires_env"] is True and rep["guard"] is True    # repoint MUST supply a matching .env + guard
    assert dv.plan_volume_action("bogus") is None


def test_new_set_config_keeps_settings_regenerates_secrets():
    cur = {"SERVER_NAME": "v.example.com", "ADMIN_USERNAME": "boss", "COMPOSE_PROFILES": "combined",
           "ENCRYPTION_KEY": "OLD-KEY", "VAULT_DB_PASSWORD": "OLD-PW", "RUN_SFTP": "1"}
    cfg = dv.new_set_config(cur, "dockvault-vault-z9", "z9")
    assert cfg["server_name"] == "v.example.com" and cfg["admin_username"] == "boss" and cfg["run_sftp"] is True
    assert cfg["encryption_key"] != "OLD-KEY" and cfg["vault_db_password"] != "OLD-PW"   # fresh secrets
    assert cfg["volume_prefix"] == "dockvault-vault-z9" and cfg["deployment_id"] == "z9"
    env = dv.parse_env("\n".join(dv.build_env_lines(cfg)))
    assert env["VAULT_VOLUME_PREFIX"] == "dockvault-vault-z9"
    # a default prefix is NOT written (keeps the historical names)
    assert "VAULT_VOLUME_PREFIX" not in dv.parse_env("\n".join(dv.build_env_lines(dict(cfg, volume_prefix="dockvault-vault"))))


def test_archive_env_is_collision_safe(tmp_path):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    (tmp_path / ".env").write_text("A=1\n", encoding="utf-8")
    a1 = tool._archive_env("dockvault-vault")
    assert os.path.basename(a1) == ".env.dockvault-vault"
    (tmp_path / ".env").write_text("A=2\n", encoding="utf-8")
    a2 = tool._archive_env("dockvault-vault")
    assert a1 != a2 and os.path.exists(a1) and os.path.exists(a2)   # never clobbers the first archive
    assert not os.path.exists(tool._env_path())                     # both were moved aside
    assert tool._archive_env("dockvault-vault") is None             # nothing left to archive -> None


def test_volume_new_authors_fresh_set_and_archives_current(tmp_path):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    old = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    tool._volume_new(old, argparse.Namespace(non_interactive=True))
    new = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert new["VAULT_VOLUME_PREFIX"].startswith("dockvault-vault-")          # a fresh named set
    assert new["ENCRYPTION_KEY"] != old["ENCRYPTION_KEY"]                     # born with fresh secrets
    assert new["VAULT_DB_PASSWORD"] != old["VAULT_DB_PASSWORD"]
    assert new["SERVER_NAME"] == old["SERVER_NAME"]                           # non-secret settings kept
    archive = tmp_path / ".env.dockvault-vault"                              # current set's .env saved
    assert archive.exists()
    assert dv.parse_env(archive.read_text(encoding="utf-8"))["ENCRYPTION_KEY"] == old["ENCRYPTION_KEY"]


def test_new_set_config_flags_generated_admin_pw():
    # A source .env that still carries ADMIN_PASSWORD -> the new set keeps it, no auto-generate flag.
    kept = dv.new_set_config({"SERVER_NAME": "v", "ADMIN_PASSWORD": "Kept-Pass-9999"},
                             "dockvault-vault-a1", "a1")
    assert kept["admin_password"] == "Kept-Pass-9999" and kept["_generated_admin_pw"] is False
    # A source .env whose spent ADMIN_PASSWORD was dropped -> the new set generates one AND flags it,
    # so the caller shows it once (the operator needs it to log into the fresh set).
    gen = dv.new_set_config({"SERVER_NAME": "v"}, "dockvault-vault-a2", "a2")
    assert gen["_generated_admin_pw"] is True and len(gen["admin_password"]) >= 8


def test_new_set_from_discards_fresh_env_but_archives_real(tmp_path):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    # A freshly-authored throwaway .env (this run, never used) is DISCARDED - no pointless archive.
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    tool._new_set_from(env, current_env_is_fresh=True)
    assert not (tmp_path / ".env.dockvault-vault").exists()                   # not archived
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["VAULT_VOLUME_PREFIX"].startswith(
        "dockvault-vault-")                                                   # the new set replaced it
    # A real, pre-existing .env is archived (and the operator warned).
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    env2 = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    tool._new_set_from(env2, current_env_is_fresh=False)
    assert (tmp_path / ".env.dockvault-vault").exists()                       # archived, not discarded


def test_remove_env_keys_drops_only_named_lines(tmp_path):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    p = str(tmp_path / ".env")
    (tmp_path / ".env").write_text("# a comment\nADMIN_PASSWORD='secret'\nSERVER_NAME='x'\n", encoding="utf-8")
    assert tool._remove_env_keys(p, ["ADMIN_PASSWORD"]) is True
    left = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "ADMIN_PASSWORD" not in left and "# a comment" in left and "SERVER_NAME='x'" in left
    assert tool._remove_env_keys(p, ["ADMIN_PASSWORD"]) is False              # already gone -> no-op


def test_env_archives_excludes_template_and_lock(tmp_path):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    for name in (".env.example", ".env.enc", ".env.dockvault-vault", ".env.dockvault-vault-x9"):
        (tmp_path / name).write_text("x\n", encoding="utf-8")
    got = sorted(os.path.basename(a) for a in tool._env_archives())
    assert got == [".env.dockvault-vault", ".env.dockvault-vault-x9"]         # template + lock excluded


def test_admin_bootstrap_done_classifies():
    def _run(marker_stdout=None, host_rc=0, psql_rc=0, raise_on=None):
        def run(args, **k):
            if raise_on and raise_on in args:
                raise OSError("boom")
            r = type("R", (), {})()
            if "hostname" in args:
                r.returncode, r.stdout = host_rc, "172.18.0.9\n"
            else:  # psql
                r.returncode, r.stdout, r.stderr = psql_rc, (marker_stdout or ""), ""
            return r
        return run
    done = dv.admin_bootstrap_done
    assert done("c", "u", "d", "pw", run=_run(marker_stdout="1\n")) is True   # marker present
    assert done("c", "u", "d", "pw", run=_run(marker_stdout="\n")) is False   # confirmed absent
    assert done("c", "u", "d", "pw", run=_run(psql_rc=1)) is None             # query failed -> unknown
    assert done("c", "u", "d", "pw", run=_run(host_rc=1)) is None             # no container IP -> unknown
    assert done("c", "u", "d", "pw", run=_run(raise_on="hostname")) is None   # exec error -> unknown


def test_strip_spent_admin_password_gated_on_marker(tmp_path, monkeypatch):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    p = str(tmp_path / ".env")

    def seed():
        (tmp_path / ".env").write_text(
            "ADMIN_PASSWORD='Strong-Pass-1234'\nVAULT_DB_PASSWORD='dbpw'\n", encoding="utf-8")
    env = {"ADMIN_PASSWORD": "Strong-Pass-1234", "VAULT_DB_PASSWORD": "dbpw"}
    # marker confirmed -> strip
    seed(); monkeypatch.setattr(dv, "admin_bootstrap_done", lambda *a, **k: True)
    tool._strip_spent_admin_password(p, env)
    assert "ADMIN_PASSWORD" not in (tmp_path / ".env").read_text(encoding="utf-8")
    # marker unknown (None) or absent (False) -> KEEP (a later boot may still need it)
    for verdict in (None, False):
        seed(); monkeypatch.setattr(dv, "admin_bootstrap_done", lambda *a, v=verdict, **k: v)
        tool._strip_spent_admin_password(p, env)
        assert "ADMIN_PASSWORD" in (tmp_path / ".env").read_text(encoding="utf-8")
    # nothing to strip -> never even probes the DB
    seed()
    monkeypatch.setattr(dv, "admin_bootstrap_done",
                        lambda *a, **k: pytest.fail("must not probe when no ADMIN_PASSWORD is set"))
    tool._strip_spent_admin_password(p, {"VAULT_DB_PASSWORD": "dbpw"})


def test_apply_cli_admin_overrides_only_when_passed(tmp_path):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    p = str(tmp_path / ".env")
    (tmp_path / ".env").write_text("ADMIN_PASSWORD='old'\nSERVER_NAME='x'\n", encoding="utf-8")
    # nothing passed -> untouched
    out = tool._apply_cli_admin_overrides(p, {"ADMIN_PASSWORD": "old"}, argparse.Namespace())
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["ADMIN_PASSWORD"] == "old"
    assert out["ADMIN_PASSWORD"] == "old"
    # explicit --admin-password -> written into .env AND reflected in the returned env
    out = tool._apply_cli_admin_overrides(p, {"ADMIN_PASSWORD": "old"},
                                          argparse.Namespace(admin_password="New-Pass-1234"))
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["ADMIN_PASSWORD"] == "New-Pass-1234"
    assert out["ADMIN_PASSWORD"] == "New-Pass-1234"


def test_apply_cli_admin_overrides_validates_password_like_fresh_path(tmp_path):
    # The reuse override must run the SAME guard as the fresh path, or a value that corrupts .env
    # quoting (a single quote) or is too weak reaches the seed and then a silent post-boot lockout.
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    p = str(tmp_path / ".env")
    (tmp_path / ".env").write_text("ADMIN_PASSWORD='keep'\n", encoding="utf-8")
    for bad in ("a'b-Str0ng-Pass", "short"):   # single quote (breaks quoting); too short
        with pytest.raises(SystemExit):
            tool._apply_cli_admin_overrides(p, {"ADMIN_PASSWORD": "keep"},
                                            argparse.Namespace(admin_password=bad))
        # rejected BEFORE any write -> the previous value is intact
        assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["ADMIN_PASSWORD"] == "keep"


def _write_target_set(tmp_path, prefix, did):
    tcfg = dict(_reusable_env_cfg(), volume_prefix=prefix, deployment_id=did)
    (tmp_path / (".env." + prefix)).write_text("\n".join(dv.build_env_lines(tcfg)) + "\n", encoding="utf-8")
    return tcfg


def test_volume_repoint_installs_target_when_guard_passes(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    tgt = _write_target_set(tmp_path, "dockvault-vault-t1", "t1")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_guard_db_secret", lambda env, **k: True)
    monkeypatch.setattr(tool, "_stop_stack", lambda: None)
    monkeypatch.setattr(tool, "_stop_db_only", lambda: None)
    monkeypatch.setattr(dv, "list_managed_volumes",
                        lambda *a, **k: [{"name": "dockvault-vault-t1_vault_pg_data", "role": "pg", "bundle": "t1"}])
    tool._volume_repoint(dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8")),
                         argparse.Namespace(non_interactive=True, target_prefix="dockvault-vault-t1", env_source=None))
    installed = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert dv.volume_prefix(installed) == "dockvault-vault-t1"                # now points at the target set
    assert installed["ENCRYPTION_KEY"] == tgt["encryption_key"]              # the TARGET set's secrets installed
    assert (tmp_path / ".env.dockvault-vault").exists()                      # previous set's .env archived


def test_volume_repoint_restores_env_when_guard_refuses(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    cur_key = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["ENCRYPTION_KEY"]
    _write_target_set(tmp_path, "dockvault-vault-t1", "t1")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_guard_db_secret", lambda env, **k: False)    # secret guard rejects the pairing
    monkeypatch.setattr(tool, "_stop_stack", lambda: None)
    monkeypatch.setattr(tool, "_stop_db_only", lambda: None)
    monkeypatch.setattr(dv, "list_managed_volumes",
                        lambda *a, **k: [{"name": "dockvault-vault-t1_vault_pg_data", "role": "pg", "bundle": "t1"}])
    tool._volume_repoint(dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8")),
                         argparse.Namespace(non_interactive=True, target_prefix="dockvault-vault-t1", env_source=None))
    restored = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert restored["ENCRYPTION_KEY"] == cur_key                             # original .env restored, repoint undone
    assert dv.volume_prefix(restored) == "dockvault-vault"
    assert not (tmp_path / ".env.dockvault-vault").exists()                  # archive was moved BACK, not left duplicated


def test_volume_repoint_refuses_env_naming_wrong_set(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    cur_key = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["ENCRYPTION_KEY"]
    wrong = dict(_reusable_env_cfg(), volume_prefix="dockvault-vault-OTHER", deployment_id="other")
    src = tmp_path / "provided.env"
    src.write_text("\n".join(dv.build_env_lines(wrong)) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "list_managed_volumes",
                        lambda *a, **k: [{"name": "dockvault-vault-t1_vault_pg_data", "role": "pg", "bundle": "t1"}])
    with pytest.raises(SystemExit):
        tool._volume_repoint(dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8")),
                             argparse.Namespace(non_interactive=True, target_prefix="dockvault-vault-t1", env_source=str(src)))
    # rejected before any archive/install -> current .env untouched
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["ENCRYPTION_KEY"] == cur_key


def test_reset_requires_confirmation_then_down_v_and_archives(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: calls.append(cmd) or _Proc(0, ""))
    # unconfirmed (non-interactive) -> no teardown, .env untouched
    tool.reset(argparse.Namespace(non_interactive=True, confirm=False))
    assert not any("down" in c for c in calls), "reset must NOT run down -v without confirmation"
    assert (tmp_path / ".env").exists()
    # confirmed -> runs down -v and moves .env aside
    tool.reset(argparse.Namespace(non_interactive=True, confirm=True))
    assert any(("down" in c and "-v" in c) for c in calls), "confirmed reset must run down -v"
    assert not (tmp_path / ".env").exists()
    assert list(tmp_path.glob(".env.removed-*")), "the destroyed set's .env must be archived aside"


def test_reset_interactive_typed_confirmation(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: calls.append(cmd) or _Proc(0, ""))
    # interactive + WRONG typed name -> cancelled: no down -v, .env kept
    monkeypatch.setattr(dv, "ask", lambda *a, **k: "not-the-name")
    tool.reset(argparse.Namespace())        # no non_interactive attr -> interactive path
    assert not any("down" in c for c in calls) and (tmp_path / ".env").exists()
    # interactive + CORRECT typed name (the set prefix) -> teardown runs
    monkeypatch.setattr(dv, "ask", lambda *a, **k: "dockvault-vault")
    tool.reset(argparse.Namespace())
    assert any(("down" in c and "-v" in c) for c in calls)
    assert not (tmp_path / ".env").exists()


def test_reset_aborts_and_keeps_env_when_down_v_fails(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: _Proc(1, "", "volume is in use"))  # down -v fails
    with pytest.raises(SystemExit):
        tool.reset(argparse.Namespace(non_interactive=True, confirm=True))
    # a FAILED teardown must NOT move the .env aside (else fresh secrets vs surviving volumes = the footgun)
    assert (tmp_path / ".env").exists() and not list(tmp_path.glob(".env.removed-*"))


@pytest.mark.docker
def test_volume_sets_coexist_and_down_v_removes_only_current_live(tmp_path):
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    compose = tmp_path / "sets.yml"
    compose.write_text(
        'name: ${VAULT_VOLUME_PREFIX:-dvvolsets}\n'
        'services:\n'
        '  probe:\n'
        '    image: busybox\n'
        '    command: ["sh","-c","echo ok; sleep 1"]\n'
        '    volumes:\n'
        '      - vault_pg_data:/data\n'
        'volumes:\n'
        '  vault_pg_data:\n'
        '    name: ${VAULT_VOLUME_PREFIX:-dvvolsets}_vault_pg_data\n'
        '    labels:\n'
        '      com.dockvault.managed: "true"\n'
        '      com.dockvault.role: "pg"\n', encoding="utf-8")
    volA, volB = "dvvolsets-a_vault_pg_data", "dvvolsets-b_vault_pg_data"

    def dc(prefix, *args):
        env = dict(os.environ, VAULT_VOLUME_PREFIX=prefix)
        return subprocess.run(["docker", "compose", "-f", str(compose), *args],
                              env=env, capture_output=True, text=True, timeout=90)

    def exists(name):
        return subprocess.run(["docker", "volume", "inspect", name],
                              capture_output=True, timeout=20).returncode == 0
    pull = subprocess.run(["docker", "pull", "busybox"],
                          capture_output=True, text=True, timeout=300)
    if pull.returncode != 0:
        pytest.skip("cannot pull busybox: %s" % (pull.stderr or "").strip()[:200])
    try:
        try:
            up_a = dc("dvvolsets-a", "up", "-d")
            up_b = dc("dvvolsets-b", "up", "-d")
        except subprocess.TimeoutExpired as exc:
            pytest.fail("the command did not finish within %s s" % exc.timeout)
        except (subprocess.SubprocessError, OSError) as exc:
            pytest.skip("docker unavailable: %s" % exc)
        # The image is local by now, so a failure here is compose or the daemon refusing to do
        # something they can do -- and the volume-set separation below would go unchecked.
        assert up_a.returncode == 0 and up_b.returncode == 0, (
            "could not bring up the two prefixed sets, so nothing about keeping them apart was "
            "checked: %s" % ((up_a.stderr or up_b.stderr) or "").strip()[:300])
        assert exists(volA) and exists(volB), "two prefixed sets must coexist side by side"
        # down -v on set B removes ONLY B's volume; A is untouched (no cross-set data loss)
        dc("dvvolsets-b", "down", "-v")
        assert not exists(volB), "down -v must remove the current set's volume"
        assert exists(volA), "the other set must be left intact"
    finally:
        dc("dvvolsets-a", "down", "-v")
        dc("dvvolsets-b", "down", "-v")
        subprocess.run(["docker", "volume", "rm", "-f", volA, volB], capture_output=True, timeout=30)


# --- backup / restore (atomic {.env + volumes} bundle) ------------------------------------
def test_coupling_fingerprint_and_manifest_carry_no_secret():
    env = {"ENCRYPTION_KEY": dv.gen_fernet_key(), "VAULT_DB_PASSWORD": dv.gen_hex(16)}
    salt = dv.gen_salt()
    fp = dv.compute_coupling_fingerprint(env, salt)
    assert len(fp) == 64 and all(c in "0123456789abcdef" for c in fp)     # sha256 hex, not the secret
    assert dv.compute_coupling_fingerprint(env, salt) == fp               # deterministic per env+salt
    assert dv.compute_coupling_fingerprint(env, dv.gen_salt()) != fp      # salted -> varies per bundle
    man = dv.build_backup_manifest("dockvault-vault-b1", "b1",
                                   [{"role": "pg", "name": "dockvault-vault-b1_vault_pg_data", "archive": "vault_pg_data.tar.gz"}],
                                   salt, env, created="20260721-000000")
    blob = json.dumps(man)
    assert env["ENCRYPTION_KEY"] not in blob and env["VAULT_DB_PASSWORD"] not in blob   # NO secret in the manifest
    assert man["volume_prefix"] == "dockvault-vault-b1" and man["bundle_id"] == "b1" and man["env_file"] == "env"


def test_verify_backup_coupling_matches_only_its_own_env():
    env = {"ENCRYPTION_KEY": dv.gen_fernet_key(), "VAULT_DB_PASSWORD": dv.gen_hex(16)}
    man = dv.build_backup_manifest("p", "b", [], dv.gen_salt(), env)
    assert dv.verify_backup_coupling(env, man) is True
    assert dv.verify_backup_coupling(dict(env, ENCRYPTION_KEY=dv.gen_fernet_key()), man) is False  # swapped key
    assert dv.verify_backup_coupling(dict(env, VAULT_DB_PASSWORD="other"), man) is False           # swapped pw
    assert dv.verify_backup_coupling(env, {}) is False                                             # no coupling
    assert dv.verify_backup_coupling(env, {"coupling": {"salt": "", "sha256": ""}}) is False


def _write_bundle(tmp_path, cfg, entries, env_override=None, name="bundle"):
    bundle = tmp_path / name
    bundle.mkdir(exist_ok=True)
    env_text = "\n".join(dv.build_env_lines(cfg)) + "\n"
    (bundle / "env").write_text(env_text, encoding="utf-8")
    manifest_env = dv.parse_env(env_text) if env_override is None else env_override
    man = dv.build_backup_manifest(cfg.get("volume_prefix", "dockvault-vault"),
                                   cfg.get("deployment_id", "default"), entries, dv.gen_salt(), manifest_env)
    (bundle / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    return bundle


def test_restore_refuses_mismatched_env(tmp_path):
    # manifest coupling is built from env A, but the bundle's `env` file is a DIFFERENT env -> refuse.
    cfg = dict(_reusable_env_cfg(), volume_prefix="dockvault-vault-r1", deployment_id="r1")
    other = {"ENCRYPTION_KEY": dv.gen_fernet_key(), "VAULT_DB_PASSWORD": dv.gen_hex(16)}
    bundle = _write_bundle(tmp_path, cfg, [], env_override=other)   # manifest fingerprints `other`, env file is cfg
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    with pytest.raises(SystemExit):
        tool._do_restore(argparse.Namespace(non_interactive=True, bundle_dir=str(bundle), force=False))


def test_valid_volume_prefix():
    assert dv.valid_volume_prefix("dockvault-vault") and dv.valid_volume_prefix("dockvault-vault-a1")
    assert not dv.valid_volume_prefix("")
    assert not dv.valid_volume_prefix("/etc")            # slash -> reject (bind-mount redirection)
    assert not dv.valid_volume_prefix("../evil")
    assert not dv.valid_volume_prefix("a b")             # space
    assert not dv.valid_volume_prefix("-leading")        # must start alnum (docker's own rule)


def test_restore_rejects_crafted_manifest(tmp_path, monkeypatch):
    # a hostile bundle can't redirect the restore's -v mount or inject via the archive name: restore
    # reconstructs names/archives from the validated prefix + a known role, never from manifest strings.
    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: False)
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    # (1) hostile prefix "/etc" -> refused before any docker call
    b1 = _write_bundle(tmp_path, dict(_reusable_env_cfg(), volume_prefix="/etc", deployment_id="x"),
                       [{"role": "pg", "name": "/etc", "archive": "a.tgz; rm -rf /"}], name="b1")
    with pytest.raises(SystemExit):
        tool._do_restore(argparse.Namespace(non_interactive=True, bundle_dir=str(b1), force=False))
    # (2) unknown volume role -> refused even with a valid prefix
    b2 = _write_bundle(tmp_path, dict(_reusable_env_cfg(), volume_prefix="dockvault-vault-ok", deployment_id="x"),
                       [{"role": "evil", "name": "n", "archive": "a"}], name="b2")
    with pytest.raises(SystemExit):
        tool._do_restore(argparse.Namespace(non_interactive=True, bundle_dir=str(b2), force=False))


def test_restore_refuses_incomplete_bundle(tmp_path):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "manifest.json").write_text("{}", encoding="utf-8")   # no `env` file alongside
    with pytest.raises(SystemExit):
        tool._do_restore(argparse.Namespace(non_interactive=True, bundle_dir=str(bundle), force=False))


def test_verify_backup_coupling_tolerates_malformed_manifest():
    env = {"ENCRYPTION_KEY": dv.gen_fernet_key(), "VAULT_DB_PASSWORD": dv.gen_hex(16)}
    for bad in ("hello", 5, [1, 2], None, {"coupling": "x"}, {"coupling": 5}, {"coupling": {}}):
        assert dv.verify_backup_coupling(env, bad) is False, "a malformed manifest must be a clean False, not a crash"


def test_restore_refuses_missing_archive(tmp_path, monkeypatch):
    # a bundle whose manifest is well-formed and coupled, valid prefix + known role, but with the
    # actual tar.gz missing -> refuse (don't restore a half-bundle).
    cfg = dict(_reusable_env_cfg(), volume_prefix="dockvault-vault-r3", deployment_id="r3")
    entries = [{"role": "pg", "name": "dockvault-vault-r3_vault_pg_data", "archive": "vault_pg_data.tar.gz"}]
    bundle = _write_bundle(tmp_path, cfg, entries, name="b3")     # _write_bundle does NOT create the tar.gz
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: False)   # not clobbering
    with pytest.raises(SystemExit):
        tool._do_restore(argparse.Namespace(non_interactive=True, bundle_dir=str(bundle), force=False))


def test_backup_aborts_and_removes_partial_on_tar_failure(tmp_path, monkeypatch, capsys):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(
        dict(_reusable_env_cfg(), volume_prefix="dockvault-vault-fail", deployment_id="f"))) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: name.endswith("_vault_pg_data"))
    monkeypatch.setattr(dv, "tar_volume", lambda *a, **k: False)        # archiving fails
    with pytest.raises(SystemExit):
        tool._do_backup(dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8")),
                        argparse.Namespace(non_interactive=True, backup_dir=str(tmp_path / "backups")))
    # it stopped at the archive, not before it
    assert "failed to archive volume dockvault-vault-fail_vault_pg_data" in " ".join(capsys.readouterr().out.split())
    # the partial, secret-bearing bundle (it holds a copy of .env) must be gone - no manifest left behind
    assert not list((tmp_path / "backups").glob("dockvault-*")), "a failed backup must leave no partial bundle"


def test_restore_refuses_clobbering_existing_volumes(tmp_path, monkeypatch):
    cfg = dict(_reusable_env_cfg(), volume_prefix="dockvault-vault-r2", deployment_id="r2")
    entries = [{"role": "pg", "name": "dockvault-vault-r2_vault_pg_data", "archive": "vault_pg_data.tar.gz"}]
    bundle = _write_bundle(tmp_path, cfg, entries)
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: True)   # the target volume already exists
    with pytest.raises(SystemExit):    # refuse without --force (coupling passes, but won't clobber)
        tool._do_restore(argparse.Namespace(non_interactive=True, bundle_dir=str(bundle), force=False))


def test_backup_writes_env_600_and_manifest_without_secret(tmp_path, monkeypatch):
    # unit-level backup (no docker): stub tar + volume_exists so only the .env-copy + manifest run.
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(
        dict(_reusable_env_cfg(), volume_prefix="dockvault-vault-b9", deployment_id="b9"))) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    # All three DATA volumes present, brand absent. Compose declares pg/storage/keys and creates
    # them on the first `up`, so a deployment missing one is not a state that exists -- and a
    # backup that captured none of them is now refused, because an upgrade takes one on the
    # operator's behalf and proceeds with an irreversible change on the strength of it.
    monkeypatch.setattr(dv, "volume_exists",
                        lambda name, **k: not name.endswith("_vault_brand"))
    monkeypatch.setattr(dv, "tar_volume", lambda vol, bundle, archive, **k: _tgz(Path(bundle) / archive) and True)
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    tool._do_backup(env, argparse.Namespace(non_interactive=True, backup_dir=str(tmp_path / "backups")))
    bundles = list((tmp_path / "backups").glob("dockvault-dockvault-vault-b9-*"))
    assert len(bundles) == 1
    bundle = bundles[0]
    man = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    # The three data volumes are recorded; brand, which genuinely may not exist, is skipped. That
    # skip is the behaviour being pinned -- a bundle that skipped ALL of them is now refused.
    assert [e["role"] for e in man["volumes"]] == ["keys", "pg", "storage"]
    assert env["ENCRYPTION_KEY"] not in json.dumps(man)       # no secret in the manifest
    assert (bundle / "env").exists()                          # the paired .env is copied in
    if os.name != "nt":
        assert (os.stat(bundle / "env").st_mode & 0o077) == 0, "the backup .env must be mode-600"
        assert (os.stat(bundle).st_mode & 0o077) == 0, "the bundle dir must be owner-only (0700)"


# A `docker` that answers as a host where the deployment is up answers for its containers (each of them runs, none is
# paused), and refuses everything else, `docker compose pause` included: there is no compose file in a test's folder.
# Each call is a line in the log.
_DOCKER_OF_A_HOST_WHERE_THE_DEPLOYMENT_RUNS = """#!/bin/sh
echo "$*" >> {log}
last=""
for a in "$@"; do last="$a"; done
case "$last" in
    {names})
        case "$*" in
            *State.Running*) echo true; exit 0;;
            *State.Paused*) echo false; exit 0;;
        esac;;
esac
echo "not answered here" >&2
exit 1
"""


def _docker_of_a_host_where_the_deployment_runs(tmp_path, monkeypatch):
    """Put that stand-in first on PATH, check that it is the docker this test's processes run, and return its log
    (no calls in it yet)."""
    bin_dir, log = tmp_path / "bin", tmp_path / "docker-calls.log"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(_DOCKER_OF_A_HOST_WHERE_THE_DEPLOYMENT_RUNS.format(
        log=shlex.quote(str(log)), names="|".join(dv.BACKUP_PAUSED_SERVICES)), encoding="utf-8")
    (bin_dir / "docker").chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir) + os.pathsep + os.environ.get("PATH", ""))
    for name in dv.BACKUP_PAUSED_SERVICES:
        answer = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name], capture_output=True,
                                text=True, timeout=20)
        assert (answer.returncode, answer.stdout.strip()) == (0, "true")
    log.unlink()
    return log


def _calls_naming_the_deployment(log):
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return [c for c in calls if set(c.split()) & set(dv.BACKUP_PAUSED_SERVICES)]


@pytest.mark.skipif(os.name == "nt", reason="the stand-in docker is a shell script")
@pytest.mark.parametrize("call", [
    ("container_running", ("vault-db",), False),
    ("container_paused", ("vault-db",), None),
    ("container_exists", ("vault-db",), False),
    ("admin_bootstrap_done", ("vault-db", dv.PG_USER, dv.PG_DB, "a-test-password"), None),
    ("read_key_canary", ("vault-db", dv.PG_USER, dv.PG_DB, "a-test-password"), None),
], ids=lambda call: call[0])
def test_a_unit_test_asks_no_docker_about_the_deployments_containers(tmp_path, monkeypatch, call):
    """What the tool asks Docker about the deployment's containers by their fixed names is answered "nothing runs" in
    a unit test (conftest.py), never by the Docker of the host the test runs on."""
    log = _docker_of_a_host_where_the_deployment_runs(tmp_path, monkeypatch)
    name, args, nothing_runs = call
    assert getattr(dv, name)(*args) == nothing_runs
    assert _calls_naming_the_deployment(log) == []


@pytest.mark.docker
def test_a_test_marked_docker_asks_the_real_docker():
    """The "nothing runs" answers are for unit tests: one marked docker drives a real engine and keeps its answers."""
    assert {name: getattr(dv, name) for name in _ASKS_DOCKER_ABOUT_THE_DEPLOYMENT} == _ASKS_DOCKER_ABOUT_THE_DEPLOYMENT
    assert dv.subprocess is subprocess
    assert dv.volume_exists.__defaults__ == (subprocess.run,)


_REAL_POPEN = subprocess.Popen


class _Started:
    """What subprocess.run gets back from the stand-in Popen below for a docker command it did not start."""

    def __init__(self, args, out, returncode, text):
        self.args, self.returncode, self.pid = list(args), returncode, 0
        self._out, self._err = (out, "") if text else (out.encode(), b"")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def communicate(self, input=None, timeout=None):
        return self._out, self._err

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        pass


def _docker_of_a_host_where_the_vault_runs(monkeypatch):
    """The docker binary of a host where the vault's web container runs 0.37.0, below subprocess.run: a docker
    command that would be started is listed (and returned) instead, and answered as that host answers; every other
    command is started as usual. On every platform, and whatever the host this runs on has or runs."""
    started = []

    def popen(args, *a, **kwargs):
        if not conftest.is_docker_command(args):
            return _REAL_POPEN(args, *a, **kwargs)
        started.append(list(args))
        text = bool(kwargs.get("text") or kwargs.get("universal_newlines") or kwargs.get("encoding"))
        if list(args[1:2]) == ["exec"] and args[-1] == "/app/VERSION":
            return _Started(args, "0.37.0\n", 0, text)
        return _Started(args, "", 1, text)
    monkeypatch.setattr(subprocess, "Popen", popen)
    return started


def test_the_stand_in_for_the_hosts_docker_sees_every_docker_command_that_would_start(monkeypatch):
    """The instrument of the test below, checked: a docker command run through the process's subprocess.run, or
    through a function of the tool's given that run, reaches it and gets the running vault's answer."""
    started = _docker_of_a_host_where_the_vault_runs(monkeypatch)
    asked = ["docker", "exec", "vault", *dv.FILE_READ, "/app/VERSION"]
    answer = subprocess.run(asked, capture_output=True, text=True, timeout=30)
    assert (answer.returncode, answer.stdout) == (0, "0.37.0\n")
    assert dv.volume_exists("dockvault-vault_vault_pg_data", run=subprocess.run) is False
    assert started == [asked, ["docker", "volume", "inspect", "dockvault-vault_vault_pg_data"]]


def test_no_update_path_in_a_unit_test_reaches_the_hosts_docker(tmp_path, monkeypatch, capsys):
    """While a vault ran on the host, five update and setup re-run tests failed: the tool asked that vault which
    version the deployment runs, and a newer one refused each change as a step back. Every docker command the tool
    runs in a unit test is now answered by conftest.py as a host where none of the vault exists; here the host's
    docker is one where the vault runs 0.37.0, and the update paths go on as if nothing ran, without starting it."""
    started = _docker_of_a_host_where_the_vault_runs(monkeypatch)
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    monkeypatch.setattr(dv, "fetch_release_tags", lambda *a, **k: [])

    # What runs: nothing, as far as the tool can tell, so the highest of what it can read.
    rerun = tmp_path / "rerun"
    rerun.mkdir()
    (rerun / "VERSION").write_text("0.15.0\n", encoding="utf-8")
    (rerun / ".env").write_text("DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.14.0\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(rerun))
    assert tool._running_version() == ("0.15.0", "this checkout's VERSION file (nothing is running to ask)")
    # A setup re-run that builds this checkout goes on, and repoints .env to the local build.
    tool._resolve_rerun_image_source(str(rerun / ".env"), argparse.Namespace(image_source="build"), interactive=False)
    assert dv.parse_env((rerun / ".env").read_text(encoding="utf-8"))["DOCKVAULT_IMAGE"] == dv.LOCAL_IMAGE

    # An update by pull goes on: 0.9.0 to 0.10.0, which against the host's 0.37.0 would be a refused step back.
    pull = tmp_path / "pull"
    pull.mkdir()
    (pull / "VERSION").write_text("0.9.0\n", encoding="utf-8")
    (pull / ".env").write_text("COMPOSE_PROFILES=combined\nDOCKVAULT_IMAGE=%s\n" % dv.LOCAL_IMAGE, encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(pull))
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: argparse.Namespace(returncode=0, stdout="", stderr=""))
    monkeypatch.setattr(tool, "_recreate_stack", lambda build: True)
    monkeypatch.setattr(tool, "_start_secure_stack", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_do_backup", lambda env, args: None)
    tool.update(argparse.Namespace(tag="v0.10.0", source=False, yes=True, non_interactive=True))
    assert dv.parse_env((pull / ".env").read_text(encoding="utf-8"))["DOCKVAULT_IMAGE"] == "%s:v0.10.0" % dv.GHCR_IMAGE
    assert "current version : 0.9.0" in " ".join(capsys.readouterr().out.split())

    # And a function of the tool's that bound subprocess.run as its default when the tool was loaded.
    assert dv.volume_exists("dockvault-vault_vault_pg_data") is False

    assert started == [], "a unit test started the host's docker: %r" % started
    # dockvault.py alone is given its own subprocess; the test process's is left as it is.
    assert dv.subprocess is not subprocess and subprocess.run is conftest._HOST_SUBPROCESS_RUN
    assert [f.__qualname__ for f in conftest.functions_of(dv)
            if any(d is conftest._HOST_SUBPROCESS_RUN for d in (f.__defaults__ or ()))
            or any(d is conftest._HOST_SUBPROCESS_RUN for d in (f.__kwdefaults__ or {}).values())] == []


@pytest.mark.skipif(os.name == "nt", reason="the stand-in docker is a shell script")
@pytest.mark.parametrize("case", ["written", "an-archive-fails", "no-volume-found"])
def test_a_unit_backup_takes_nothing_from_a_host_where_the_deployment_runs(tmp_path, monkeypatch, capsys, case):
    """The full suite runs every test, unit ones too, on a host where a deployment is up. A unit backup there reaches
    the step it tests: it does not find that deployment running, pause it, or stop because the pause failed."""
    log = _docker_of_a_host_where_the_deployment_runs(tmp_path, monkeypatch)
    root = tmp_path / "deployment"
    root.mkdir()
    (root / ".env").write_text("\n".join(dv.build_env_lines(
        dict(_reusable_env_cfg(), volume_prefix="dockvault-vault-g1", deployment_id="g1"))) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(root))
    found = {"written": lambda name: not name.endswith("_vault_brand"),
             "an-archive-fails": lambda name: name.endswith("_vault_pg_data"),
             "no-volume-found": lambda name: False}[case]
    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: found(name))
    monkeypatch.setattr(dv, "tar_volume", lambda vol, bundle, archive, **k: case != "an-archive-fails"
                        and _tgz(Path(bundle) / archive) and True)
    args = argparse.Namespace(non_interactive=True, backup_dir=str(tmp_path / "backups"))
    env = dv.parse_env((root / ".env").read_text(encoding="utf-8"))
    if case == "written":
        tool._do_backup(env, args)
        assert len(list((tmp_path / "backups").glob("dockvault-dockvault-vault-g1-*"))) == 1
    else:
        with pytest.raises(SystemExit):
            tool._do_backup(env, args)
        said = " ".join(capsys.readouterr().out.split())
        assert {"an-archive-fails": "failed to archive volume dockvault-vault-g1_vault_pg_data",
                "no-volume-found": "no archive was made"}[case] in said
    assert _calls_naming_the_deployment(log) == []


@pytest.mark.docker
def test_backup_restore_round_trip_live(tmp_path, monkeypatch):
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    prefix = "dvbakreplace"
    cfg = dict(_reusable_env_cfg(), volume_prefix=prefix, deployment_id="live")
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(cfg)) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    # Isolate the volume-REPLACE round trip from the stack lifecycle: restore now stops the stack
    # before and starts it after, but this bare test dir has no compose file/Dockerfile, so stub the
    # three lifecycle calls (each covered by its own test) and record that they ran in the right order.
    calls = []
    monkeypatch.setattr(tool, "_stop_stack", lambda: calls.append("stop"))
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: (calls.append("start"), True)[1])
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    # Isolate from the fixed-name liveness guard: this test drives only its own volumes with a stubbed
    # lifecycle, so pretend no `vault-db` is up (a real one on the dev host is unrelated to this set).
    # The guard itself is covered by test_restore_aborts_if_database_still_running_after_stop.
    monkeypatch.setattr(dv, "container_running", lambda name, **k: False)
    # Nor another folder's vault, beside which it refuses (tests/test_dockvault_only_its_own_containers.py).
    monkeypatch.setattr(dv, "running_folders", lambda *a, **k: [])
    names = dv.set_volume_names(prefix)
    vols = [names["pg"], names["storage"], names["keys"]]

    def run(*a):
        return subprocess.run(list(a), capture_output=True, text=True, timeout=90)
    try:
        try:
            for v in vols:
                run("docker", "volume", "create", v)
            seed = run("docker", "run", "--rm", "-v", names["keys"] + ":/d", "busybox",
                       "sh", "-c", "echo SECRET-DATA-42 > /d/marker.txt")
            if seed.returncode != 0:
                pytest.skip("docker run unavailable: %s" % seed.stderr[:120])
        except subprocess.TimeoutExpired as exc:
            pytest.fail("the command did not finish within %s s" % exc.timeout)
        except (subprocess.SubprocessError, OSError) as exc:
            pytest.skip("docker unavailable: %s" % exc)
        backup_dir = tmp_path / "backups"
        tool._do_backup(dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8")),
                        argparse.Namespace(non_interactive=True, backup_dir=str(backup_dir)))
        bundles = list(backup_dir.glob("dockvault-%s-*" % prefix))
        assert len(bundles) == 1
        bundle = bundles[0]
        assert cfg["encryption_key"] not in (bundle / "manifest.json").read_text(encoding="utf-8")
        # Change the live data AFTER the backup: delete the backed-up file, add a NEW one. A correct
        # restore must REPLACE (bring the marker back, DROP the new file), not MERGE (which used to
        # leave the post-backup file in place -- the "restored, saw the same files" bug).
        run("docker", "run", "--rm", "-v", names["keys"] + ":/d", "busybox", "sh", "-c",
            "rm -f /d/marker.txt && echo POST-BACKUP > /d/added_after.txt")
        # The volumes exist now -> restore needs --force; non-interactive --force skips the typed confirm.
        tool._do_restore(argparse.Namespace(non_interactive=True, bundle_dir=str(bundle), force=True))
        got = run("docker", "run", "--rm", "-v", names["keys"] + ":/d:ro", "busybox", "cat", "/d/marker.txt")
        assert "SECRET-DATA-42" in got.stdout, "restore must bring back the backed-up file"
        leftover = run("docker", "run", "--rm", "-v", names["keys"] + ":/d:ro", "busybox",
                       "sh", "-c", "ls /d/added_after.txt 2>&1 || echo GONE")
        assert "GONE" in leftover.stdout, "restore must REPLACE not merge: the post-backup file must be gone"
        assert calls and calls[0] == "stop" and "start" in calls, "restore must stop before and start after"
        assert (tmp_path / ".env").exists()          # the paired .env was installed
    finally:
        for v in vols:
            run("docker", "volume", "rm", "-f", v)


@pytest.mark.docker
def test_backup_lock_restore_round_trip_live(tmp_path, monkeypatch):
    """A SEALED backup (--lock) round-trips: the bundle carries env.enc (no plaintext env), a wrong
    passphrase fails WITHOUT touching the stack, and the correct passphrase restores the volumes AND
    installs the unsealed .env. Recoverability is the whole point -- prove it on real volumes."""
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    if dv.load_fernet() is None:
        pytest.skip("cryptography not installed")
    prefix = "dvbaklock"
    cfg = dict(_reusable_env_cfg(), volume_prefix=prefix, deployment_id="live")
    env_text = "\n".join(dv.build_env_lines(cfg)) + "\n"
    (tmp_path / ".env").write_text(env_text, encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    calls = []
    monkeypatch.setattr(tool, "_stop_stack", lambda: calls.append("stop"))
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: (calls.append("start"), True)[1])
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    monkeypatch.setattr(dv, "container_running", lambda name, **k: False)
    monkeypatch.setattr(dv, "running_folders", lambda *a, **k: [])
    names = dv.set_volume_names(prefix)
    vols = [names["pg"], names["storage"], names["keys"]]
    pf = tmp_path / "pass.txt"
    pf.write_text("seal-passphrase-live-1\n", encoding="utf-8")
    wrong = tmp_path / "wrong.txt"
    wrong.write_text("not-the-passphrase\n", encoding="utf-8")

    def run(*a):
        return subprocess.run(list(a), capture_output=True, text=True, timeout=90)
    try:
        try:
            for v in vols:
                run("docker", "volume", "create", v)
            seed = run("docker", "run", "--rm", "-v", names["keys"] + ":/d", "busybox",
                       "sh", "-c", "echo SEALED-DATA-7 > /d/marker.txt")
            if seed.returncode != 0:
                pytest.skip("docker run unavailable: %s" % seed.stderr[:120])
        except subprocess.TimeoutExpired as exc:
            pytest.fail("the command did not finish within %s s" % exc.timeout)
        except (subprocess.SubprocessError, OSError) as exc:
            pytest.skip("docker unavailable: %s" % exc)
        backup_dir = tmp_path / "backups"
        tool._do_backup(dv.parse_env(env_text), argparse.Namespace(
            non_interactive=True, backup_dir=str(backup_dir), lock=True,
            passphrase_file=str(pf), passphrase_stdin=False, hint=None, recovery_out=None))
        bundle = list(backup_dir.glob("dockvault-%s-*" % prefix))[0]
        assert (bundle / "env.enc").exists(), "a sealed backup carries env.enc"
        assert not (bundle / "env").exists(), "a sealed backup has NO plaintext env"

        # Wrong passphrase must fail BEFORE the stack is touched (no 'stop' recorded).
        with pytest.raises(SystemExit):
            tool._do_restore(argparse.Namespace(non_interactive=True, bundle_dir=str(bundle),
                             force=True, passphrase_file=str(wrong), passphrase_stdin=False,
                             use_recovery_key=False, recovery_key_file=None))
        assert "stop" not in calls, "a wrong passphrase must not stop/touch the deployment"

        # Change the live data, then restore with the correct passphrase: REPLACE + unseal the .env.
        run("docker", "run", "--rm", "-v", names["keys"] + ":/d", "busybox", "sh", "-c",
            "rm -f /d/marker.txt && echo POST > /d/added_after.txt")
        # Perturb the on-host .env so the final assertion proves the restore actually re-wrote it from
        # the UNSEALED bundle (not that it was merely left unchanged from setup).
        (tmp_path / ".env").write_text("STALE_BEFORE_RESTORE=1\n", encoding="utf-8")
        tool._do_restore(argparse.Namespace(non_interactive=True, bundle_dir=str(bundle), force=True,
                         passphrase_file=str(pf), passphrase_stdin=False, use_recovery_key=False,
                         recovery_key_file=None))
        got = run("docker", "run", "--rm", "-v", names["keys"] + ":/d:ro", "busybox", "cat", "/d/marker.txt")
        assert "SEALED-DATA-7" in got.stdout, "restore of a sealed backup brings back the data"
        leftover = run("docker", "run", "--rm", "-v", names["keys"] + ":/d:ro", "busybox",
                       "sh", "-c", "ls /d/added_after.txt 2>&1 || echo GONE")
        assert "GONE" in leftover.stdout, "sealed restore REPLACES, not merges"
        assert calls and calls[0] == "stop" and "start" in calls
        assert (tmp_path / ".env").read_text(encoding="utf-8") == env_text, "the unsealed .env is installed"
    finally:
        for v in vols:
            run("docker", "volume", "rm", "-f", v)


def test_restore_stops_before_replacing_and_starts_after(tmp_path, monkeypatch):
    # No docker: prove _do_restore STOPS the stack before it clears/extracts a volume and STARTS +
    # health-checks after, in that order -- the fix for extracting pg_data under a live Postgres
    # (which never took effect and risked corruption).
    cfg = dict(_reusable_env_cfg(), volume_prefix="dockvault-vault-ord", deployment_id="ord")
    entries = [{"role": "pg", "name": "dockvault-vault-ord_vault_pg_data", "archive": "vault_pg_data.tar.gz"}]
    bundle = _write_bundle(tmp_path, cfg, entries, name="bord")
    _tgz(bundle / "vault_pg_data.tar.gz")     # the pre-flight archive check reads it through
    (tmp_path / ".env").write_text("x=1\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    order = []
    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: False)          # no clobber gate
    monkeypatch.setattr(dv, "container_running", lambda name, **k: False)      # nothing live to stop
    monkeypatch.setattr(dv, "clear_volume", lambda vol, **k: order.append("clear") or True)
    monkeypatch.setattr(dv, "untar_volume", lambda vol, *a, **k: order.append("untar") or True)
    monkeypatch.setattr(dv, "docker_available", lambda **k: (True, "ok"))
    monkeypatch.setattr(dv, "_copy_secret", lambda *a, **k: None)
    monkeypatch.setattr(dv, "tighten_secret_file", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_stop_stack", lambda: order.append("stop"))
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: (order.append("start"), True)[1])
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    tool._do_restore(argparse.Namespace(non_interactive=True, bundle_dir=str(bundle), force=False))
    assert order.index("stop") < order.index("clear") < order.index("untar") < order.index("start"), order


def test_restore_interactive_over_existing_requires_typed_confirm(tmp_path, monkeypatch):
    # An interactive restore OVER existing volumes must be gated by a typed set-name confirm; a wrong
    # answer cancels before anything is stopped, cleared or extracted.
    cfg = dict(_reusable_env_cfg(), volume_prefix="dockvault-vault-cfm", deployment_id="cfm")
    entries = [{"role": "pg", "name": "dockvault-vault-cfm_vault_pg_data", "archive": "vault_pg_data.tar.gz"}]
    bundle = _write_bundle(tmp_path, cfg, entries, name="bcfm")
    _tgz(bundle / "vault_pg_data.tar.gz")
    (tmp_path / ".env").write_text("x=1\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    touched = []
    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: True)           # over-existing
    monkeypatch.setattr(dv, "container_running", lambda name, **k: False)
    monkeypatch.setattr(dv, "ask", lambda *a, **k: "not-the-set")              # wrong confirmation
    monkeypatch.setattr(dv, "clear_volume", lambda *a, **k: touched.append("clear") or True)
    monkeypatch.setattr(dv, "untar_volume", lambda *a, **k: touched.append("untar") or True)
    monkeypatch.setattr(tool, "_stop_stack", lambda: touched.append("stop"))
    # interactive (no non_interactive) + force so it clears the clobber gate and reaches the confirm.
    tool._do_restore(argparse.Namespace(bundle_dir=str(bundle), force=True))
    assert touched == [], "a wrong typed confirm must cancel before stopping/clearing/extracting"


def test_restore_aborts_if_database_still_running_after_stop(tmp_path, monkeypatch):
    # If the stop failed/timed out and the database is still up, restore must ABORT before clearing
    # any volume - never wipe pg_data out from under a live Postgres.
    cfg = dict(_reusable_env_cfg(), volume_prefix="dockvault-vault-live", deployment_id="live")
    entries = [{"role": "pg", "name": "dockvault-vault-live_vault_pg_data", "archive": "vault_pg_data.tar.gz"}]
    bundle = _write_bundle(tmp_path, cfg, entries, name="blive")
    _tgz(bundle / "vault_pg_data.tar.gz")
    (tmp_path / ".env").write_text("x=1\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    touched = []
    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: False)          # no clobber gate
    monkeypatch.setattr(dv, "container_running", lambda name, **k: True)       # DB stays up after stop
    monkeypatch.setattr(dv, "clear_volume", lambda *a, **k: touched.append("clear") or True)
    monkeypatch.setattr(dv, "untar_volume", lambda *a, **k: touched.append("untar") or True)
    monkeypatch.setattr(tool, "_stop_stack", lambda: touched.append("stop"))
    with pytest.raises(SystemExit):
        tool._do_restore(argparse.Namespace(non_interactive=True, bundle_dir=str(bundle), force=False))
    assert "clear" not in touched and "untar" not in touched, "must not wipe a volume under a live DB"


# --- backup directory resolution ---------------------------------------------------------
def test_parse_backup_dirs_single_list_and_blanks():
    assert dv.parse_backup_dirs(None) == [] and dv.parse_backup_dirs("") == []
    assert dv.parse_backup_dirs("/a/b") == ["/a/b"]
    assert dv.parse_backup_dirs(os.pathsep.join(["/a", " /b ", ""])) == ["/a", "/b"]   # list + blanks
    assert dv.parse_backup_dirs("/a\n/b") == ["/a", "/b"]                              # newline-separated
    expanded = dv.parse_backup_dirs("~/x")[0]                                          # ~ is expanded
    assert "~" not in expanded and expanded.startswith(os.path.expanduser("~"))


def test_app_data_backup_root_per_platform(monkeypatch):
    home = os.path.expanduser("~")
    monkeypatch.setattr(dv.os, "name", "nt")
    monkeypatch.setenv("LOCALAPPDATA", os.path.join("C:", "Local"))
    assert dv._app_data_backup_root() == os.path.join("C:", "Local", "DockVault", "backups")
    monkeypatch.setattr(dv.os, "name", "posix")
    monkeypatch.setattr(dv.sys, "platform", "darwin")
    assert dv._app_data_backup_root() == os.path.join(home, "Library", "Application Support", "DockVault", "backups")
    monkeypatch.setattr(dv.sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", os.path.join("/", "xdg"))
    assert dv._app_data_backup_root() == os.path.join("/", "xdg", "DockVault", "backups")
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    assert dv._app_data_backup_root() == os.path.join(home, ".local", "share", "DockVault", "backups")


def test_default_backup_dir_precedence_and_fallback(tmp_path, monkeypatch):
    good = tmp_path / "envdir"; good.mkdir()
    (tmp_path / "nope").write_text("iamafile", encoding="utf-8")     # a FILE, so <file>/x is unwritable
    monkeypatch.setenv("DOCKVAULT_BACKUP_DIR", os.pathsep.join([str(tmp_path / "nope" / "x"), str(good)]))
    assert dv.default_backup_dir() == str(good)                       # first WRITABLE of the env list
    monkeypatch.delenv("DOCKVAULT_BACKUP_DIR", raising=False)
    appdir = tmp_path / "appdata"
    monkeypatch.setattr(dv, "_app_data_backup_root", lambda: str(appdir))
    assert dv.default_backup_dir() == str(appdir) and appdir.is_dir()  # falls to the per-OS app-data dir


def test_backup_root_explicit_list_picks_first_writable(tmp_path):
    (tmp_path / "b1file").write_text("x", encoding="utf-8")           # a FILE -> <file>/sub unwritable
    good = tmp_path / "b2"
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = argparse.Namespace(backup_dir=os.pathsep.join([str(tmp_path / "b1file" / "sub"), str(good)]))
    assert tool._backup_root(args) == str(good) and good.is_dir()


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_a_backup_folder_that_was_already_there_keeps_its_mode(tmp_path, monkeypatch):
    """Probing a --backup-dir made every one of them 0700, an existing folder too: under sudo, a shared folder
    (/srv/backups, a mount point) was taken away from everyone else. Only a folder the tool makes is made 0700;
    each backup inside is 0700 anyway."""
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o755)
    made = tmp_path / "made" / "backups"
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    assert tool._backup_root(argparse.Namespace(backup_dir=str(shared))) == str(shared)
    assert dv._writable_dir(str(shared)) is True
    assert (os.stat(shared).st_mode & 0o777) == 0o755, "an existing folder keeps its mode"
    assert tool._backup_root(argparse.Namespace(backup_dir=str(made))) == str(made)
    assert (os.stat(made).st_mode & 0o777) == 0o700, "a folder the tool makes is 0700"
    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: not name.endswith("_vault_brand"))
    monkeypatch.setattr(dv, "container_running", lambda name, **k: False)
    monkeypatch.setattr(dv, "tar_volume", lambda vol, bundle, archive, **k: _tgz(Path(bundle) / archive) and True)
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(dict(_reusable_env_cfg(), volume_prefix="dvmode",
                                                                     deployment_id="m"))) + "\n", encoding="utf-8")
    tool._do_backup(tool._load_env(), argparse.Namespace(non_interactive=True, backup_dir=str(shared)))
    assert (os.stat(shared).st_mode & 0o777) == 0o755
    bundle = next(shared.iterdir())
    assert (os.stat(bundle).st_mode & 0o777) == 0o700, "the backup itself is 0700"


def test_backup_search_roots_includes_legacy(tmp_path, monkeypatch):
    monkeypatch.delenv("DOCKVAULT_BACKUP_DIR", raising=False)
    legacy = tmp_path / "backups"; legacy.mkdir()                     # the historical <root>/backups
    appdir = tmp_path / "app"; appdir.mkdir()
    monkeypatch.setattr(dv, "_app_data_backup_root", lambda: str(appdir))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    roots = tool._backup_search_roots(argparse.Namespace(backup_dir=None))
    assert os.path.abspath(str(legacy)) in roots, "the legacy <root>/backups must always be searched"
    assert os.path.abspath(str(appdir)) in roots


def test_list_bundles_newest_first_and_legacy_not_orphaned(tmp_path, monkeypatch):
    monkeypatch.delenv("DOCKVAULT_BACKUP_DIR", raising=False)
    r1 = tmp_path / "loc1"; r1.mkdir()
    legacy = tmp_path / "backups"; legacy.mkdir()
    monkeypatch.setattr(dv, "_app_data_backup_root", lambda: str(r1))
    older = legacy / "dockvault-set-20260101-000000"; older.mkdir()
    newer = r1 / "dockvault-set-20260102-000000"; newer.mkdir()
    os.utime(older, (1000, 1000)); os.utime(newer, (2000, 2000))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    got = tool._list_bundles(argparse.Namespace(backup_dir=None))
    assert got and got[0] == os.path.abspath(str(newer)), "newest bundle must be listed first"
    assert os.path.abspath(str(older)) in got, "a bundle in the legacy dir must not be orphaned"


def test_list_backups_shows_candidates_without_creating(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("DOCKVAULT_BACKUP_DIR", raising=False)
    appdir = tmp_path / "app"            # deliberately NOT pre-created
    monkeypatch.setattr(dv, "_app_data_backup_root", lambda: str(appdir))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    tool._list_backups(argparse.Namespace(backup_dir=None))
    out = capsys.readouterr().out
    assert str(appdir) in out                                   # the write candidate is shown
    assert not appdir.exists(), "listing must NOT create the backup directory (it is read-only)"


# --- stop / down / lock secret-hygiene ----------------------------------------------------
def _dc_recorder(calls):
    return lambda *a, **k: (calls.append(a), type("R", (), {"returncode": 0})())[1]


def test_stop_keeps_containers_via_compose_stop(tmp_path, monkeypatch, capsys):
    # Docker-aligned: `stop` keeps the (stopped) containers -> `compose stop`, and warns loudly that
    # their secrets remain in Docker's on-disk config until `down` removes them.
    (tmp_path / ".env").write_text("x=1\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda **k: (True, "ok"))
    calls = []
    monkeypatch.setattr(tool, "_run_dc", _dc_recorder(calls))
    tool.stop(argparse.Namespace())
    assert calls == [(*dv.BOTH_LAYOUTS, "stop")], "stop must keep containers (compose stop)"
    assert "run 'down'" in capsys.readouterr().out, "stop must point at 'down' to clear the config secrets"


def test_down_removes_containers_and_never_passes_v(tmp_path, monkeypatch):
    # Docker-aligned: `down` runs `compose down` (removing the containers clears their secrets from
    # Docker's on-disk config) and MUST NEVER pass -v (data volumes must survive). --yes bypasses confirm.
    (tmp_path / ".env").write_text("x=1\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda **k: (True, "ok"))
    calls = []
    monkeypatch.setattr(tool, "_run_dc", _dc_recorder(calls))
    tool.down(argparse.Namespace(lock=False, yes=True))
    assert calls and calls[0] == (*dv.BOTH_LAYOUTS, "down"), "down must run `compose down`"
    assert "-v" not in calls[0], "down must NEVER pass -v"


def test_down_confirms_and_a_declined_prompt_removes_nothing(tmp_path, monkeypatch, capsys):
    # Without --yes, `down` asks first; a declined answer removes nothing and seals nothing.
    (tmp_path / ".env").write_text("x=1\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda **k: (True, "ok"))
    calls = []
    monkeypatch.setattr(tool, "_run_dc", _dc_recorder(calls))
    monkeypatch.setattr(dv, "confirm", lambda *a, **k: False)        # operator declines
    locked = []
    monkeypatch.setattr(tool, "lock", lambda args=None: locked.append(True))
    tool.down(argparse.Namespace(lock=True, yes=False))
    assert calls == [], "a declined confirm must remove nothing"
    assert locked == [], "a declined down must not seal .env either"
    assert "Cancelled" in capsys.readouterr().out


def test_down_non_interactive_without_yes_refuses(tmp_path, monkeypatch):
    # Automation must be explicit: a --non-interactive run without --yes removes nothing.
    (tmp_path / ".env").write_text("x=1\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda **k: (True, "ok"))
    calls = []
    monkeypatch.setattr(tool, "_run_dc", _dc_recorder(calls))
    tool.down(argparse.Namespace(lock=False, yes=False, non_interactive=True))
    assert calls == [], "non-interactive without --yes must not remove containers"


def test_down_removal_confirm_defaults_to_no(tmp_path, monkeypatch):
    # The reachable automation path is a bare `down` with a piped/closed stdin, where confirm() returns
    # its DEFAULT. That default must be NO, so a script that forgot --yes does not silently remove the
    # containers. (This is the path the real argparse can emit -- `down` has no --non-interactive flag.)
    (tmp_path / ".env").write_text("x=1\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda **k: (True, "ok"))
    calls = []
    monkeypatch.setattr(tool, "_run_dc", _dc_recorder(calls))
    seen = {}

    def _confirm_returns_default(prompt, pal, default=True):
        seen["default"] = default
        return default                      # emulate a piped/EOF stdin (confirm returns its default)

    monkeypatch.setattr(dv, "confirm", _confirm_returns_default)
    tool.down(argparse.Namespace(lock=False, yes=False))
    assert seen.get("default") is False, "the removal confirm must default to NO"
    assert calls == [], "a piped/EOF stdin (default no) must not remove containers"


def test_only_down_lock_seals_env(tmp_path, monkeypatch):
    # --lock lives on `down` only (down --lock removes containers AND seals .env). `stop` never seals.
    (tmp_path / ".env").write_text("x=1\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda **k: (True, "ok"))
    monkeypatch.setattr(tool, "_run_dc", _dc_recorder([]))
    locked = []
    monkeypatch.setattr(tool, "lock", lambda args=None: locked.append(True))
    tool.down(argparse.Namespace(lock=True, yes=True))
    assert locked == [True], "down --lock must seal .env after removing the containers"


def test_status_warns_when_locked_but_container_exists(tmp_path, monkeypatch, capsys):
    # LOCKED (.env absent) but a container still exists -> warn the secrets remain in Docker's config.
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_is_locked", lambda: True)
    monkeypatch.setattr(dv, "docker_available", lambda **k: (True, "ok"))
    monkeypatch.setattr(dv, "container_exists", lambda name, **k: True)
    tool._print_status("combined")            # tmp_path has no .env -> the locked branch
    out = capsys.readouterr().out
    assert "STILL in Docker" in out, "status must warn that a lingering container still holds the secrets"


def test_status_no_warning_when_locked_and_no_container(tmp_path, monkeypatch, capsys):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_is_locked", lambda: True)
    monkeypatch.setattr(dv, "docker_available", lambda **k: (True, "ok"))
    monkeypatch.setattr(dv, "container_exists", lambda name, **k: False)
    tool._print_status("combined")
    assert "STILL in Docker" not in capsys.readouterr().out


# --- update + logs helpers ----------------------------------------------------------------
def test_update_version_helpers():
    assert dv.parse_semver("v0.6.0") == (0, 6, 0) and dv.parse_semver("1.2.3-rc1") == (1, 2, 3)
    assert dv.parse_semver("nightly") is None and dv.parse_semver("") is None
    assert dv.compare_semver("v0.6.0", "v0.5.9") == 1 and dv.compare_semver("v0.5.0", "v0.6.0") == -1
    assert dv.compare_semver("1.0.0", "v1.0.0") == 0
    assert dv.is_downgrade("v0.6.0", "v0.5.0") and not dv.is_downgrade("v0.5.0", "v0.6.0")
    assert not dv.is_downgrade("unknown", "v0.6.0") and not dv.is_downgrade("v0.6.0", "unknown")
    data = [{"tag_name": "v0.6.0"}, {"tag_name": "v0.5.4"}, {"tag_name": "nightly"},
            {"tag_name": "v0.6.0"}, {"nope": 1}, "junk"]
    assert dv.parse_releases(data) == ["v0.6.0", "v0.5.4"]         # newest-first, semver-only, de-duped
    assert dv.parse_releases("nope") == [] and dv.parse_releases(None) == []
    # fail-closed to [] on a network/parse error; parse on success
    assert dv.fetch_release_tags(fetch=lambda u: (_ for _ in ()).throw(OSError("no net"))) == []
    assert dv.fetch_release_tags(fetch=lambda u: data) == ["v0.6.0", "v0.5.4"]


def test_read_version_file(tmp_path):
    assert dv.read_version_file(str(tmp_path)) == "unknown"
    (tmp_path / "VERSION").write_text("0.6.0\n", encoding="utf-8")
    assert dv.read_version_file(str(tmp_path)) == "0.6.0"


def test_logs_enable_opts_in_plan_and_pepper(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    recreated = []
    monkeypatch.setattr(tool, "_recreate_stack", lambda build: recreated.append(build) or True)
    tool.logs(argparse.Namespace(non_interactive=True, enable=True))
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert env["PLAN_LOG_PULL"] == "true" and len(env.get("LOG_TOKEN_PEPPER", "")) >= 32
    assert recreated == [False], "an env-only change must recreate WITHOUT --build (no image clobber)"


def test_logs_without_enable_changes_nothing(tmp_path, monkeypatch):
    # the guided helper must ONLY guide opt-in - opting out leaves the (default-off) exposure untouched.
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    before = (tmp_path / ".env").read_text(encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    tool.logs(argparse.Namespace(non_interactive=True, enable=False))
    assert (tmp_path / ".env").read_text(encoding="utf-8") == before, "logs opt-out must not touch .env"


@pytest.mark.parametrize("tag, yes, said", [
    (None, True, "no version named: with --non-interactive, say which one with --tag (e.g. --tag v0.8.0)"),
    ("v0.7.0", False, "not confirmed: with --non-interactive, --yes says that the version change may go ahead")])
def test_an_update_nobody_can_answer_for_fails_and_says_what_is_missing(tmp_path, monkeypatch, capsys, tag, yes, said):
    """A script goes by the exit code: "Cancelled." with 0 looked like a finished update."""
    tool, started = _to_update(tmp_path, monkeypatch, ["v0.7.0", "v0.8.0"])
    before = (tmp_path / ".env").read_bytes()
    with pytest.raises(SystemExit) as ended:
        tool.update(argparse.Namespace(non_interactive=True, tag=tag, source=False, yes=yes))
    assert ended.value.code == 1 and started == [] and (tmp_path / ".env").read_bytes() == before
    out = capsys.readouterr().out
    assert said in out and "Nothing changed." in out and "Cancelled" not in out


def test_update_cancels_without_a_tag(tmp_path, monkeypatch, capsys):
    """Somebody at a terminal who names none has decided against it: no failure."""
    tool, started = _to_update(tmp_path, monkeypatch, [])
    monkeypatch.setattr(dv, "ask", lambda *a, **k: "")
    tool.update(argparse.Namespace(non_interactive=False, tag=None, source=False, yes=False))
    assert started == [], "update with no tag must not recreate the stack"
    assert "Cancelled." in capsys.readouterr().out


def _to_update(tmp_path, monkeypatch, tags):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    (tmp_path / "VERSION").write_text("0.6.0\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "fetch_release_tags", lambda *a, **k: tags)
    monkeypatch.setattr(tool, "_running_version", lambda *a, **k: ("0.6.0", "the running container"))
    started = []
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: started.append(1) or True)
    return tool, started


def test_update_from_source_checks_out_and_recreates(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    (tmp_path / "VERSION").write_text("0.6.0\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: calls.append(cmd) or _Proc(0, ""))
    started = []
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: started.append(1) or True)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    # Record the backup instead of taking one. An update now gates on a backup whenever the hop
    # cannot be described -- and it cannot be here, because the version comes from the file rather
    # than a running container. Taking a real one against faked docker fails, correctly: there are
    # no volumes to archive. These tests are about the checkout and pull paths, so the demand is
    # asserted and the work is skipped.
    backups = []
    monkeypatch.setattr(tool, "_do_backup", lambda env, args: backups.append(True))
    # a change confirmed via --yes, built from source (going back from a guessed origin is refused
    # unless forced; that is pinned in tests/test_data_requirements.py)
    tool.update(argparse.Namespace(non_interactive=True, tag="v0.7.0", source=True, yes=True))
    assert any(("checkout" in c and "v0.7.0" in c) for c in calls), "must git checkout the chosen tag"
    assert started == [1]
    assert backups, "a change from a guessed origin proceeded without demanding a backup"


def test_update_pull_path_sets_image_and_recreates_without_build(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    (tmp_path / "VERSION").write_text("0.6.0\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: calls.append(cmd) or _Proc(0, ""))
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    # Record the backup instead of taking one. An update now gates on a backup whenever the hop
    # cannot be described -- and it cannot be here, because the version comes from the file rather
    # than a running container. Taking a real one against faked docker fails, correctly: there are
    # no volumes to archive. These tests are about the checkout and pull paths, so the demand is
    # asserted and the work is skipped.
    backups = []
    monkeypatch.setattr(tool, "_do_backup", lambda env, args: backups.append(True))
    tool.update(argparse.Namespace(non_interactive=True, tag="v0.7.0", source=False, yes=True))  # upgrade, pull
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert env["DOCKVAULT_IMAGE"] == "ghcr.io/dockvault/vault:v0.7.0"
    assert any("pull" in c for c in calls), "pull path must 'docker compose pull'"
    recreate = [c for c in calls if "up" in c]
    assert recreate and all("--build" not in c for c in recreate), \
        "the pull path must recreate WITHOUT --build (else it clobbers the pulled image)"


# --- image source: build this checkout vs pull a published release ---------------------------
def test_release_image_ref_normalises_the_version():
    assert dv.release_image_ref("0.9.0") == "ghcr.io/dockvault/vault:v0.9.0"
    assert dv.release_image_ref("v0.9.0") == "ghcr.io/dockvault/vault:v0.9.0"
    assert dv.release_image_ref("") == ""
    assert dv.release_image_ref("unknown") == "", "an unreadable VERSION means 'no release to pull'"


def test_uses_release_image_distinguishes_published_from_local():
    assert dv.uses_release_image({"DOCKVAULT_IMAGE": "ghcr.io/dockvault/vault:v0.9.0"})
    assert dv.uses_release_image({"DOCKVAULT_IMAGE": "ghcr.io/dockvault/vault@sha256:abc"})
    assert not dv.uses_release_image({"DOCKVAULT_IMAGE": dv.LOCAL_IMAGE})
    assert not dv.uses_release_image({}), "an unset image is the compose default: a local build"
    # a look-alike registry must not be mistaken for the published repository
    assert not dv.uses_release_image({"DOCKVAULT_IMAGE": "ghcr.io/dockvault/vault-fork:v0.9.0"})


def test_non_interactive_setup_builds_this_checkout_by_default(tmp_path):
    # Automation reproducing a checkout must build it, never silently run a different artifact.
    (tmp_path / "VERSION").write_text("0.9.0\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = argparse.Namespace(non_interactive=True, image_source=None)
    assert tool._resolve_setup_image(args, interactive=False) == ""


def test_setup_image_source_release_pins_the_matching_release(tmp_path, monkeypatch):
    (tmp_path / "VERSION").write_text("0.9.0\n", encoding="utf-8")
    monkeypatch.setattr(dv, "fetch_release_tags", lambda *a, **k: ["v0.9.0", "v0.8.0"])
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = argparse.Namespace(non_interactive=True, image_source="release")
    assert tool._resolve_setup_image(args, interactive=False) == "ghcr.io/dockvault/vault:v0.9.0"


def test_setup_image_source_release_falls_back_when_unpublished(tmp_path, monkeypatch, capsys):
    # A checkout ahead of the last release (plain `main`) names a tag that was never published.
    # Authoring it would strand the operator on a pull that cannot succeed.
    (tmp_path / "VERSION").write_text("0.9.1\n", encoding="utf-8")
    monkeypatch.setattr(dv, "fetch_release_tags", lambda *a, **k: ["v0.9.0", "v0.8.0"])
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = argparse.Namespace(non_interactive=True, image_source="release")
    assert tool._resolve_setup_image(args, interactive=False) == ""
    assert "not published" in capsys.readouterr().out


def test_setup_image_source_release_proceeds_when_github_is_unreachable(tmp_path, monkeypatch):
    # fetch_release_tags fails closed to []. That means "could not check", not "not published" —
    # so the explicit request stands and the pull reports any real failure.
    (tmp_path / "VERSION").write_text("0.9.0\n", encoding="utf-8")
    monkeypatch.setattr(dv, "fetch_release_tags", lambda *a, **k: [])
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = argparse.Namespace(non_interactive=True, image_source="release")
    assert tool._resolve_setup_image(args, interactive=False) == "ghcr.io/dockvault/vault:v0.9.0"


def test_describe_image_mode_reads_release_vs_local():
    assert "published release" in dv.describe_image_mode({"DOCKVAULT_IMAGE": "ghcr.io/dockvault/vault:v0.14.0"})
    assert dv.describe_image_mode({"DOCKVAULT_IMAGE": "ghcr.io/dockvault/vault:v0.14.0"}).endswith("v0.14.0")
    assert "local build" in dv.describe_image_mode({"DOCKVAULT_IMAGE": dv.LOCAL_IMAGE})
    assert "local build" in dv.describe_image_mode({}), "an unset image is a local build"


def test_rerun_image_target_build_repoints_a_release_pin_to_local():
    # THE gap: a release-pinned deployment asked to `build` must switch to the local image so a
    # re-run runs freshly-pulled source instead of re-pulling the old release.
    env = {"DOCKVAULT_IMAGE": "ghcr.io/dockvault/vault:v0.14.0"}
    assert dv.rerun_image_target(env, "build", "0.15.0") == ("set", dv.LOCAL_IMAGE)


def test_rerun_image_target_build_is_a_noop_when_already_local():
    assert dv.rerun_image_target({"DOCKVAULT_IMAGE": dv.LOCAL_IMAGE}, "build", "0.15.0") == ("keep", None)
    assert dv.rerun_image_target({}, "build", "0.15.0") == ("keep", None)


def test_rerun_image_target_release_pins_and_is_noop_when_matching():
    # switching a local build back to a published release
    assert dv.rerun_image_target({"DOCKVAULT_IMAGE": dv.LOCAL_IMAGE}, "release", "0.14.0") == \
        ("set", "ghcr.io/dockvault/vault:v0.14.0")
    # already on that exact release -> no rewrite
    assert dv.rerun_image_target({"DOCKVAULT_IMAGE": "ghcr.io/dockvault/vault:v0.14.0"}, "release", "0.14.0") == \
        ("keep", None)


def test_rerun_image_target_release_with_no_version_keeps():
    # No usable VERSION -> never author a broken pin.
    assert dv.rerun_image_target({"DOCKVAULT_IMAGE": dv.LOCAL_IMAGE}, "release", "") == ("keep", None)


def test_rerun_image_target_empty_choice_keeps_current_mode():
    # A plain restart (no --image-source, Enter=keep) must not silently switch modes.
    for env in ({"DOCKVAULT_IMAGE": "ghcr.io/dockvault/vault:v0.14.0"}, {"DOCKVAULT_IMAGE": dv.LOCAL_IMAGE}, {}):
        assert dv.rerun_image_target(env, "", "0.15.0") == ("keep", None)
        assert dv.rerun_image_target(env, None, "0.15.0") == ("keep", None)


def test_resolve_rerun_image_source_build_flag_repoints_env(tmp_path, monkeypatch):
    # End to end: a release-pinned .env + `setup --image-source build` (non-interactive) repoints
    # DOCKVAULT_IMAGE to the local build so _start_secure_stack will build the checkout.
    (tmp_path / "VERSION").write_text("0.15.0\n", encoding="utf-8")
    env_path = tmp_path / ".env"
    env_path.write_text("DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.14.0\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    # The deployment runs the release its .env pins. Asked for real, the version would be that of whatever vault
    # runs on the test host, and a newer one there refuses this re-run as a step back.
    monkeypatch.setattr(tool, "_running_version", lambda *a, **k: ("0.14.0", "the running container"))
    args = argparse.Namespace(image_source="build")
    tool._resolve_rerun_image_source(str(env_path), args, interactive=False)
    env = dv.parse_env(env_path.read_text(encoding="utf-8"))
    assert env["DOCKVAULT_IMAGE"] == dv.LOCAL_IMAGE
    assert not dv.uses_release_image(env)


def test_resolve_rerun_image_source_default_keeps_current(tmp_path, monkeypatch):
    # Interactive re-run, operator presses Enter (keep) -> .env unchanged.
    (tmp_path / "VERSION").write_text("0.15.0\n", encoding="utf-8")
    env_path = tmp_path / ".env"
    env_path.write_text("DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.14.0\n", encoding="utf-8")
    monkeypatch.setattr(dv, "ask", lambda *a, **k: "1")  # "Keep current"
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = argparse.Namespace(image_source=None)
    tool._resolve_rerun_image_source(str(env_path), args, interactive=True)
    env = dv.parse_env(env_path.read_text(encoding="utf-8"))
    assert env["DOCKVAULT_IMAGE"] == "ghcr.io/dockvault/vault:v0.14.0"


def test_resolve_rerun_image_source_release_unpublished_keeps_env(tmp_path, monkeypatch, capsys):
    # Switching to "release" when this checkout is ahead of the last published release must NOT
    # repoint .env to an unpublished tag (the pull would fail with a broken pin left behind).
    (tmp_path / "VERSION").write_text("0.99.0\n", encoding="utf-8")
    monkeypatch.setattr(dv, "fetch_release_tags", lambda *a, **k: ["v0.14.0", "v0.13.0"])
    env_path = tmp_path / ".env"
    env_path.write_text("DOCKVAULT_IMAGE=%s\n" % dv.LOCAL_IMAGE, encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    # The local build of this checkout is what runs (see the build-flag test).
    monkeypatch.setattr(tool, "_running_version", lambda *a, **k: ("0.99.0", "the running container"))
    args = argparse.Namespace(image_source="release")
    tool._resolve_rerun_image_source(str(env_path), args, interactive=False)
    env = dv.parse_env(env_path.read_text(encoding="utf-8"))
    assert env["DOCKVAULT_IMAGE"] == dv.LOCAL_IMAGE, "must not pin an unpublished release on a re-run"
    assert "not published" in capsys.readouterr().out


@pytest.mark.parametrize("choice, pinned", [
    ("release", "ghcr.io/dockvault/vault:v0.34.0"),
    ("build", "ghcr.io/dockvault/vault:v0.34.0"),
    (None, dv.LOCAL_IMAGE),
], ids=["pull-the-release", "build-this-checkout", "keep-a-local-build"])
def test_a_setup_rerun_never_goes_back_to_an_older_version(tmp_path, monkeypatch, capsys, choice, pinned):
    """'Pull the published release image' pinned this checkout's VERSION, which an update by pull leaves behind
    (0.33.6 here, under a deployment that runs 0.34.0); building, or rebuilding a kept local build, starts the same
    older version. Setup went back over the data with none of update's checks: it now refuses, before .env or the
    stack is changed, and names the update command that checks first."""
    (tmp_path / "VERSION").write_text("0.33.6\n", encoding="utf-8")
    monkeypatch.setattr(dv, "fetch_release_tags", lambda *a, **k: ["v0.34.0", "v0.33.6"])
    env_path = tmp_path / ".env"
    env_path.write_text("DOCKVAULT_IMAGE=%s\n" % pinned, encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_running_version", lambda *a, **k: ("0.34.0", "the running container"))
    with pytest.raises(SystemExit):
        tool._resolve_rerun_image_source(str(env_path), argparse.Namespace(image_source=choice), interactive=False)
    assert env_path.read_text(encoding="utf-8") == "DOCKVAULT_IMAGE=%s\n" % pinned
    said = " ".join(capsys.readouterr().out.split())
    assert "0.33.6, which is older than 0.34.0, the version this deployment has run" in said
    assert "python dockvault.py update --tag v0.33.6" in said


def test_a_setup_rerun_with_nothing_running_is_held_back_by_the_release_env_pins(tmp_path, monkeypatch, capsys):
    """Nothing running and no container: the release .env pins (0.34.0) is the version the data was last on, and
    pulling the checkout's older release over it is refused just the same."""
    (tmp_path / "VERSION").write_text("0.33.6\n", encoding="utf-8")
    monkeypatch.setattr(dv, "fetch_release_tags", lambda *a, **k: ["v0.34.0", "v0.33.6"])
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: _Proc(1, b"" if "cp" in cmd else "", "no container"))
    env_path = tmp_path / ".env"
    env_path.write_text("DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.34.0\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    with pytest.raises(SystemExit):
        tool._resolve_rerun_image_source(str(env_path), argparse.Namespace(image_source="release"), interactive=False)
    assert env_path.read_text(encoding="utf-8") == "DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.34.0\n"
    assert "the release image .env names (nothing is running to ask)" in " ".join(capsys.readouterr().out.split())


@pytest.mark.parametrize("version", ["0.34.0", "0.34.1"])
def test_a_setup_rerun_to_the_same_or_a_newer_version_goes_on(tmp_path, monkeypatch, version):
    (tmp_path / "VERSION").write_text(version + "\n", encoding="utf-8")
    env_path = tmp_path / ".env"
    env_path.write_text("DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.34.0\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_running_version", lambda *a, **k: ("0.34.0", "the running container"))
    tool._resolve_rerun_image_source(str(env_path), argparse.Namespace(image_source="build"), interactive=False)
    assert dv.parse_env(env_path.read_text(encoding="utf-8"))["DOCKVAULT_IMAGE"] == dv.LOCAL_IMAGE


def test_resolve_rerun_image_source_interactive_build_choice_repoints(tmp_path, monkeypatch):
    # Interactive re-run, operator picks "2) Build from this checkout" -> repoints to local build.
    (tmp_path / "VERSION").write_text("0.15.0\n", encoding="utf-8")
    env_path = tmp_path / ".env"
    env_path.write_text("DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.14.0\n", encoding="utf-8")
    monkeypatch.setattr(dv, "ask", lambda *a, **k: "2")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    # The release the .env pins is what runs, not whatever vault runs on the test host (see the build-flag test).
    monkeypatch.setattr(tool, "_running_version", lambda *a, **k: ("0.14.0", "the running container"))
    args = argparse.Namespace(image_source=None)
    tool._resolve_rerun_image_source(str(env_path), args, interactive=True)
    env = dv.parse_env(env_path.read_text(encoding="utf-8"))
    assert env["DOCKVAULT_IMAGE"] == dv.LOCAL_IMAGE


def test_interactive_setup_offers_the_release_and_accepts_the_default(tmp_path, monkeypatch):
    (tmp_path / "VERSION").write_text("0.9.0\n", encoding="utf-8")
    monkeypatch.setattr(dv, "fetch_release_tags", lambda *a, **k: ["v0.9.0"])
    monkeypatch.setattr("builtins.input", lambda *a, **k: "")        # bare Enter -> offered default
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = argparse.Namespace(non_interactive=False, image_source=None)
    assert tool._resolve_setup_image(args, interactive=True) == "ghcr.io/dockvault/vault:v0.9.0"


def test_interactive_setup_can_still_choose_a_source_build(tmp_path, monkeypatch):
    (tmp_path / "VERSION").write_text("0.9.0\n", encoding="utf-8")
    monkeypatch.setattr("builtins.input", lambda *a, **k: "2")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = argparse.Namespace(non_interactive=False, image_source=None)
    assert tool._resolve_setup_image(args, interactive=True) == ""


def test_authored_env_pins_the_image_only_when_a_release_was_chosen():
    cfg = _reusable_env_cfg()
    assert "DOCKVAULT_IMAGE" not in dv.parse_env("\n".join(dv.build_env_lines(cfg))), \
        "a build-from-source install must author the .env it always has"
    cfg["dockvault_image"] = "ghcr.io/dockvault/vault:v0.9.0"
    pinned = dv.parse_env("\n".join(dv.build_env_lines(cfg)))
    assert pinned["DOCKVAULT_IMAGE"] == "ghcr.io/dockvault/vault:v0.9.0"


def _docker(calls, image_here, pull_ok=True):
    """subprocess.run as Docker answers it: `docker image inspect` finds the image only when `image_here`; a pull
    succeeds when `pull_ok`; everything else succeeds. Every command is recorded in `calls`."""
    def run(cmd, **k):
        calls.append(cmd)
        if cmd[:3] == ["docker", "image", "inspect"]:
            return _Proc(0 if image_here else 1, "sha256:abc\n" if image_here else "")
        if "pull" in cmd:
            return _Proc(0 if pull_ok else 1, "")
        return _Proc(0, "")
    return run


def test_start_pulls_and_never_builds_over_a_release_image(tmp_path, monkeypatch):
    # The gap this closes: `setup` is the documented idempotent upgrade path, so a re-run over a
    # release-image deployment used to rebuild — replacing the published image with a local build
    # wearing its version tag.
    cfg = _reusable_env_cfg()
    cfg["dockvault_image"] = "ghcr.io/dockvault/vault:v0.9.0"
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(cfg)) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", _docker(calls, image_here=False))
    assert tool._start_secure_stack() is True
    assert any("pull" in c for c in calls), "a release-image deployment pulls an image it does not have"
    ups = [c for c in calls if "up" in c]
    assert ups and all("--build" not in c for c in ups), "and must never rebuild over the release"
    assert calls.index([c for c in calls if "pull" in c][0]) < calls.index(ups[0])


def test_start_uses_a_release_image_already_here_without_the_registry(tmp_path, monkeypatch, capsys):
    """Each start pulled the pinned tag again: offline (or with the registry down) the vault could not start from the
    image it already had, and a tag moved on the registry reached the deployment with none of update's gates."""
    cfg = _reusable_env_cfg()
    cfg["dockvault_image"] = "ghcr.io/dockvault/vault:v0.9.0"
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(cfg)) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", _docker(calls, image_here=True, pull_ok=False))
    assert tool._start_secure_stack() is True
    assert not [c for c in calls if "pull" in c], "an image already here is not pulled again"
    assert ["docker", "image", "inspect", "--format", "{{.Id}}", "ghcr.io/dockvault/vault:v0.9.0"] in calls
    ups = [c for c in calls if "up" in c]
    assert ups and all("--build" not in c for c in ups)
    assert "Using ghcr.io/dockvault/vault:v0.9.0, already on this host (no pull)" in capsys.readouterr().out


def _restarting(tmp_path, monkeypatch, image_here, pull_ok, image="ghcr.io/dockvault/vault:v0.9.0"):
    cfg = _reusable_env_cfg()
    cfg["dockvault_image"] = image
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(cfg)) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", _docker(calls, image_here=image_here, pull_ok=pull_ok))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_print_status", lambda *a, **k: None)
    return tool, calls


def _compose_verb(calls, verb):
    return [i for i, c in enumerate(calls) if c[:2] == ["docker", "compose"] and verb in c]


def test_restart_takes_nothing_down_when_the_release_image_is_neither_here_nor_pullable(tmp_path, monkeypatch,
                                                                                       capsys):
    """restart used to take the containers down and only then need the registry: offline, the vault stayed down."""
    tool, calls = _restarting(tmp_path, monkeypatch, image_here=False, pull_ok=False)
    with pytest.raises(SystemExit):
        tool.restart()
    assert _compose_verb(calls, "pull") and not _compose_verb(calls, "down") and not _compose_verb(calls, "up")
    assert "Nothing was taken down" in capsys.readouterr().out


def test_restart_pulls_a_missing_release_image_before_it_takes_anything_down(tmp_path, monkeypatch):
    tool, calls = _restarting(tmp_path, monkeypatch, image_here=False, pull_ok=True)
    tool.restart()
    pulls, downs, ups = (_compose_verb(calls, v) for v in ("pull", "down", "up"))
    assert pulls and downs and ups and pulls[0] < downs[0] < ups[0]


def test_restart_with_the_release_image_here_needs_no_registry(tmp_path, monkeypatch):
    tool, calls = _restarting(tmp_path, monkeypatch, image_here=True, pull_ok=False)
    tool.restart()
    downs, ups = _compose_verb(calls, "down"), _compose_verb(calls, "up")
    assert not _compose_verb(calls, "pull") and downs and ups and downs[0] < ups[0]


def _restarting_a_build(tmp_path, monkeypatch, build_ok=True, checkout="0.34.0", running="0.34.0"):
    """restart of a deployment that builds from source (DOCKVAULT_IMAGE the local build), this checkout's VERSION
    `checkout`, the deployment running `running`; `docker compose build` succeeds when `build_ok`."""
    tool, calls = _restarting(tmp_path, monkeypatch, image_here=True, pull_ok=False, image=dv.LOCAL_IMAGE)
    (tmp_path / "VERSION").write_text(checkout + "\n", encoding="utf-8")
    answer = dv.subprocess.run

    def run(cmd, **k):
        r = answer(cmd, **k)
        if cmd[:2] == ["docker", "compose"] and "build" in cmd and not build_ok:
            return _Proc(1, "")
        return r

    monkeypatch.setattr(dv.subprocess, "run", run)
    monkeypatch.setattr(tool, "_running_version", lambda *a, **k: (running, "the running container"))
    return tool, calls


def test_restart_of_a_deployment_that_builds_from_source_builds_before_it_takes_anything_down(tmp_path,
                                                                                            monkeypatch):
    """restart took the stack down and only then built it (start's up --build): a build that failed left nothing
    running. It now builds first."""
    tool, calls = _restarting_a_build(tmp_path, monkeypatch)
    tool.restart()
    builds, downs, ups = (_compose_verb(calls, v) for v in ("build", "down", "up"))
    assert builds and downs and ups and builds[0] < downs[0] < ups[0]


def test_restart_of_a_deployment_that_builds_from_source_takes_nothing_down_when_its_build_fails(
        tmp_path, monkeypatch, capsys):
    tool, calls = _restarting_a_build(tmp_path, monkeypatch, build_ok=False)
    with pytest.raises(SystemExit):
        tool.restart()
    assert _compose_verb(calls, "build") and not _compose_verb(calls, "down") and not _compose_verb(calls, "up")
    said = " ".join(capsys.readouterr().out.split())
    assert "The build failed" in said and "Nothing was taken down: the deployment keeps running as it is." in said


@pytest.mark.parametrize("failure", [OSError(2, "No such file or directory"),
                                     subprocess.TimeoutExpired(["docker", "compose", "build"], 1800)],
                         ids=["cannot-run", "timed-out"])
def test_restart_of_a_deployment_that_builds_from_source_takes_nothing_down_when_its_build_cannot_finish(
        tmp_path, monkeypatch, capsys, failure):
    """A build that could not be run, or ran out of time, is no build: the deployment keeps running as it is (a build
    that timed out and was counted as done would be followed by the teardown)."""
    tool, calls = _restarting_a_build(tmp_path, monkeypatch)
    answer = dv.subprocess.run

    def run(cmd, **k):
        if cmd[:2] == ["docker", "compose"] and "build" in cmd:
            calls.append(cmd)
            raise failure
        return answer(cmd, **k)

    monkeypatch.setattr(dv.subprocess, "run", run)
    with pytest.raises(SystemExit):
        tool.restart()
    assert _compose_verb(calls, "build") and not _compose_verb(calls, "down") and not _compose_verb(calls, "up")
    said = " ".join(capsys.readouterr().out.split())
    assert "docker compose build failed" in said
    assert "Nothing was taken down: the deployment keeps running as it is." in said


def test_restart_never_builds_a_checkout_older_than_the_version_the_deployment_runs(tmp_path, monkeypatch, capsys):
    """A checkout moved back (an older tag checked out) would be built and started over data a newer version wrote:
    the image refuses to start on it, and nothing would run. Refused before anything is built or taken down."""
    tool, calls = _restarting_a_build(tmp_path, monkeypatch, checkout="0.33.6", running="0.34.0")
    with pytest.raises(SystemExit):
        tool.restart()
    assert not _compose_verb(calls, "build") and not _compose_verb(calls, "down") and not _compose_verb(calls, "up")
    said = " ".join(capsys.readouterr().out.split())
    assert ("restart would build and start this checkout at 0.33.6, which is older than 0.34.0, the version this "
            "deployment has run (from the running container)") in said
    # A deployment that builds this checkout: update builds it only with --source (without, it pulls instead).
    assert "python dockvault.py update --tag v0.33.6 --source does" in said
    assert "Nothing was built or taken down." in said


def test_restart_builds_a_checkout_newer_than_the_version_the_deployment_runs(tmp_path, monkeypatch):
    tool, calls = _restarting_a_build(tmp_path, monkeypatch, checkout="0.34.1", running="0.34.0")
    tool.restart()
    assert _compose_verb(calls, "build") and _compose_verb(calls, "up")


def test_start_never_builds_a_checkout_older_than_the_version_the_deployment_runs(tmp_path, monkeypatch, capsys):
    """start alone built a deployment that builds from source from the checkout as it is (up --build), an older one
    too: its image refuses to start on the newer data, and the deployment was left with nothing running. Refused, as
    restart and setup refuse it, before anything is built."""
    tool, calls = _restarting_a_build(tmp_path, monkeypatch, checkout="0.33.6", running="0.34.0")
    with pytest.raises(SystemExit):
        tool.start()
    assert not _compose_verb(calls, "build") and not _compose_verb(calls, "up")
    said = " ".join(capsys.readouterr().out.split())
    assert ("start would build and start this checkout at 0.33.6, which is older than 0.34.0, the version this "
            "deployment has run (from the running container)") in said
    assert "python dockvault.py update --tag v0.33.6 --source does" in said
    assert "Nothing was built or taken down." in said


@pytest.mark.parametrize("checkout", ["0.34.0", "0.34.1"])
def test_start_builds_a_checkout_as_new_as_the_version_the_deployment_runs(tmp_path, monkeypatch, checkout):
    tool, calls = _restarting_a_build(tmp_path, monkeypatch, checkout=checkout, running="0.34.0")
    tool.start()
    ups = _compose_verb(calls, "up")
    assert ups and "--build" in calls[ups[0]]


def test_start_of_a_release_image_deployment_does_not_ask_the_version_it_runs(tmp_path, monkeypatch):
    """A release image is the version it names: start uses it as it is, and the checkout is not what runs. An update
    by pull leaves the checkout's VERSION behind the release it pulled (here 0.33.6 under a 0.34.0 deployment), and
    start must not take that for an older checkout to build."""
    tool, calls = _restarting(tmp_path, monkeypatch, image_here=True, pull_ok=False,
                              image="ghcr.io/dockvault/vault:v0.34.0")
    (tmp_path / "VERSION").write_text("0.33.6\n", encoding="utf-8")
    monkeypatch.setattr(tool, "_running_version", lambda *a, **k: pytest.fail("the running version was asked"))
    tool.start()
    assert _compose_verb(calls, "up")


def test_start_builds_when_no_release_image_is_pinned(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: calls.append(cmd) or _Proc(0, ""))
    assert tool._start_secure_stack() is True
    assert not any("pull" in c for c in calls), "a source deployment must not pull a release"
    ups = [c for c in calls if "up" in c]
    assert ups and any("--build" in c for c in ups), "it builds this checkout"


def test_start_reports_the_remedy_when_the_release_cannot_be_pulled(tmp_path, monkeypatch, capsys):
    cfg = _reusable_env_cfg()
    cfg["dockvault_image"] = "ghcr.io/dockvault/vault:v9.9.9"
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(cfg)) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", _docker(calls, image_here=False, pull_ok=False))
    assert tool._start_secure_stack() is False
    assert not [c for c in calls if "up" in c], "a failed pull must not go on to start anything"
    assert "--image-source build" in capsys.readouterr().out


def test_update_from_source_stops_pointing_at_the_release_it_replaces(tmp_path, monkeypatch):
    # --source builds locally, and `up --build` tags its output with whatever DOCKVAULT_IMAGE says.
    # Left on the pulled release's reference, the build would wear that release's name and version.
    cfg = _reusable_env_cfg()
    cfg["dockvault_image"] = "ghcr.io/dockvault/vault:v0.9.0"
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(cfg)) + "\n", encoding="utf-8")
    (tmp_path / "VERSION").write_text("0.9.0\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: _Proc(0, ""))
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: True)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    # The origin comes from a guess (nothing runs), so the update gates on a backup. Recorded rather
    # than taken: against faked docker there are no volumes to archive, and this test is about the
    # image reference the build inherits.
    backups = []
    monkeypatch.setattr(tool, "_do_backup", lambda env, args: backups.append(True))
    tool.update(argparse.Namespace(non_interactive=True, tag="v0.9.1", source=True, yes=True))
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert env["DOCKVAULT_IMAGE"] == dv.LOCAL_IMAGE
    assert backups, "a change from a guessed origin proceeded without demanding a backup"


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs host openssl for a BYO pair")
def test_setup_byo_cert_mode_installs_pair(tmp_path):
    cert, key = _mkpair(tmp_path / "src")
    root = tmp_path / "root"
    root.mkdir()
    env = dict(os.environ, DOCKVAULT_ROOT=str(root), NO_COLOR="1")
    r = subprocess.run(
        [sys.executable, str(ROOT / "dockvault.py"), "setup", "--non-interactive",
         "--server-name", "localhost", "--admin-password", "Strong-Pass-1234",
         "--cert-mode", "byo", "--cert-path", str(cert), "--key-path", str(key), "--no-start"],
        env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "BEGIN CERTIFICATE" in (root / "certs" / "cert.pem").read_text(encoding="utf-8", errors="ignore")
    installed_key = root / "certs" / "key.pem"
    if os.access(str(installed_key), os.R_OK):
        assert dv.cert_key_match(str(root / "certs" / "cert.pem"), str(installed_key)) is True
    else:
        # Not run as root, with Docker on this host: a container handed the key to the app's user and kept it 600
        # (rather than making it world-readable), so this user no longer reads it.
        assert os.stat(installed_key).st_uid == dv.APP_UID
        assert (os.stat(installed_key).st_mode & 0o777) == 0o600
        assert "re-owned to uid %d" % dv.APP_UID in r.stdout
    assert "bring-your-own" in r.stdout


# --- docker compose must never block on an invisible prompt -----------------------------------
def test_compose_calls_close_stdin(tmp_path, monkeypatch):
    """Every `docker compose` invocation runs with stdin CLOSED.

    Compose asks a BLOCKING yes/no on stdin when an existing volume's labels don't match the compose
    file ("Volume X exists but doesn't match configuration in compose file. Recreate (data will be
    lost)?"). With stdin inherited that prompt hangs the tool - and with the output captured it is
    also INVISIBLE, so the operator sees a frozen screen and a stray 'y' would destroy the data
    volume. DEVNULL makes Compose take its safe default (keep the volume)."""
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    seen = []
    monkeypatch.setattr(dv.subprocess, "run",
                        lambda cmd, **k: seen.append((cmd, k)) or _Proc(0, ""))
    # Nothing already running, so the probe issues its compose calls for real. Stubbed rather than
    # left to the host: whether a vault-db happens to exist here must not decide what this asserts.
    monkeypatch.setattr(dv, "container_running", lambda name: False)
    tool._start_db_only()
    tool._stop_db_only()
    tool._stop_stack()
    tool._recreate_stack(build=True)
    assert seen, "no compose call was made"
    assert len([cmd for cmd, _ in seen if cmd[:2] == ["docker", "compose"]]) >= 3
    for cmd, kw in seen:
        assert cmd[:2] in (["docker", "compose"], ["docker", "ps"])
        assert kw.get("stdin") is dv.subprocess.DEVNULL, \
            "%s ran with stdin open - Compose could block on an unseen prompt" % " ".join(cmd[:4])

def _without_the_start_check(tool, monkeypatch):
    """The profile's reconciliation alone: the checkout's build and the image's start check before it
    (test_dockvault_start_check.py) answer as done."""
    monkeypatch.setattr(tool, "_build_checkout", lambda: True)
    monkeypatch.setattr(tool, "_refuse_what_the_vault_refuses", lambda *a, **k: None)


@pytest.mark.parametrize(
    ("profile", "inactive"),
    [
        ("split", ("--profile", "combined", "rm", "-s", "-f", "vault")),
        ("combined", ("--profile", "split", "rm", "-s", "-f", "vault-api", "vault-sftp")),
    ],
)
def test_recreate_removes_only_inactive_app_profile_before_up(
        tmp_path, monkeypatch, profile, inactive):
    (tmp_path / ".env").write_text(f"COMPOSE_PROFILES={profile}\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    calls = []
    monkeypatch.setattr(
        tool,
        "_run_dc",
        lambda *args, **kwargs: calls.append((args, kwargs)) or _Proc(0, ""),
    )

    _without_the_start_check(tool, monkeypatch)
    assert tool._recreate_stack(build=True) is True
    assert calls[0][0] == inactive
    assert calls[0][1]["capture"] is False
    assert "-v" not in calls[0][0]
    assert calls[1][0] == ("up", "--build", "-d", "--force-recreate")


@pytest.mark.parametrize(
    ("env_line", "selected", "inactive"),
    [
        ("COMPOSE_PROFILES=sftp\n", "split", ("--profile", "combined", "rm", "-s", "-f", "vault")),
        ("COMPOSE_PROFILES=\n", "combined", ("--profile", "split", "rm", "-s", "-f", "vault-api", "vault-sftp")),
        ("SERVER_NAME=localhost\n", "combined", ("--profile", "split", "rm", "-s", "-f", "vault-api", "vault-sftp")),
    ],
)
def test_recreate_persists_legacy_or_empty_profile_before_compose(
        tmp_path, monkeypatch, env_line, selected, inactive):
    env_path = tmp_path / ".env"
    env_path.write_text(env_line, encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    calls = []

    def run_dc(*args, **kwargs):
        persisted = dv.parse_env(env_path.read_text(encoding="utf-8"))
        assert persisted["COMPOSE_PROFILES"] == selected
        calls.append((args, kwargs))
        return _Proc(0, "")

    monkeypatch.setattr(tool, "_run_dc", run_dc)

    _without_the_start_check(tool, monkeypatch)
    assert tool._recreate_stack(build=False) is True
    assert calls[0][0] == inactive
    assert calls[1][0] == ("up", "-d", "--force-recreate")
    assert dv.parse_env(env_path.read_text(encoding="utf-8"))["COMPOSE_PROFILES"] == selected


def test_recreate_fails_closed_when_inactive_profile_cleanup_fails(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=split\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    calls = []
    monkeypatch.setattr(
        tool,
        "_run_dc",
        lambda *args, **kwargs: calls.append(args) or _Proc(1, ""),
    )

    _without_the_start_check(tool, monkeypatch)
    assert tool._recreate_stack(build=True) is False
    assert calls == [("--profile", "combined", "rm", "-s", "-f", "vault")]


@pytest.mark.parametrize("profile", ["combined,split", "split,split", "bogus"])
def test_recreate_fails_closed_before_compose_for_invalid_profile(
        tmp_path, monkeypatch, profile):
    (tmp_path / ".env").write_text(f"COMPOSE_PROFILES={profile}\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    calls = []
    monkeypatch.setattr(
        tool,
        "_run_dc",
        lambda *args, **kwargs: calls.append((args, kwargs)) or _Proc(0, ""),
    )

    assert tool._recreate_stack(build=True) is False
    assert calls == []


def test_setup_rejects_invalid_profile_before_mutating_existing_env(tmp_path):
    lines = dv.build_env_lines(_reusable_env_cfg())
    lines = [
        "COMPOSE_PROFILES=combined,split"
        if line.startswith("COMPOSE_PROFILES=")
        else line
        for line in lines
    ]
    env_path = tmp_path / ".env"
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    before = env_path.read_bytes()
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))

    with pytest.raises(SystemExit) as exc:
        tool.setup(argparse.Namespace(no_start=True))

    assert exc.value.code == 1
    assert env_path.read_bytes() == before


def test_start_db_only_streams_so_docker_errors_are_visible(tmp_path, monkeypatch):
    """The db-only start must NOT capture output: Compose's own progress/errors are the operator's
    only diagnosis when it fails, and a captured stream is what made the prompt invisible."""
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    seen = {}
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: seen.update(k) or _Proc(1, ""))
    monkeypatch.setattr(dv, "container_running", lambda name: False)   # host-independent
    assert tool._start_db_only() is False                      # non-zero exit is reported honestly
    assert seen.get("capture_output") is not True, "compose output must reach the terminal"


def test_wait_db_ready_reports_progress_and_closes_stdin(tmp_path, monkeypatch):
    import time as _t
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    seen = []
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: seen.append(k) or _Proc(1, ""))
    monkeypatch.setattr(_t, "sleep", lambda *_a: None)
    ticks = []
    assert tool._wait_db_ready(tries=3, tick=ticks.append) is False
    assert len(ticks) == 3, "each poll must report progress so a 40s wait never looks frozen"
    assert all(k.get("stdin") is dv.subprocess.DEVNULL for k in seen)


def test_waiting_tick_prints_only_every_ten_seconds(capsys):
    tool = dv.DockVault(dv.Palette(False))
    for s in (0, 2, 4, 6, 8, 10, 12, 20):
        tool._waiting_tick(s)
    out = capsys.readouterr().out
    assert out.count("still waiting") == 2 and "(10s)" in out and "(20s)" in out


# --- failures show the logs instead of a bare "check the logs" --------------------------------
def test_tail_logs_prints_container_output(tmp_path, monkeypatch, capsys):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    cmds = []
    monkeypatch.setattr(dv.subprocess, "run",
                        lambda cmd, **k: cmds.append(cmd) or _Proc(0, "PermissionError: [Errno 13]"))
    tool._tail_logs("vault-api", lines=25)
    out = capsys.readouterr().out
    assert "PermissionError" in out, "the operator must see the actual failure, not a pointer to it"
    assert cmds and "logs" in cmds[0] and "vault-api" in cmds[0] and "25" in cmds[0]


def test_web_service_per_profile():
    assert dv.DockVault._web_service("split") == "vault-api"
    assert dv.DockVault._web_service("combined") == "vault"
    assert dv.DockVault._web_service(None) == "vault"


def test_setup_tails_logs_and_fails_when_the_stack_does_not_start(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "_cert_pair_present", lambda *a, **k: True)
    monkeypatch.setattr(dv, "apply_cert_owner", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "cert_readable_by_app_uid", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_guard_db_secret", lambda env, **k: True)
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: False)            # the stack fails
    tailed = []
    monkeypatch.setattr(tool, "_tail_logs", lambda svc=None, lines=40: tailed.append(svc))
    with pytest.raises(SystemExit):
        tool.setup(argparse.Namespace(no_start=False, non_interactive=True))
    assert tailed == ["vault"], "a failed start must surface the failing container's logs"


# --- the TLS key must be readable by the container's app user ---------------------------------
def test_cert_readable_probe_classifies_docker_failure_as_undetermined(monkeypatch):
    monkeypatch.setattr(dv.shutil, "which", lambda *_a: "/usr/bin/docker")
    assert dv.cert_readable_by_app_uid("/c", run=lambda *a, **k: _Proc(0)) is True
    assert dv.cert_readable_by_app_uid("/c", run=lambda *a, **k: _Proc(1)) is False
    for rc in (125, 126, 127):     # docker itself failed -> "unknown", never a permission verdict
        assert dv.cert_readable_by_app_uid("/c", run=lambda *a, **k: _Proc(rc)) is None
    assert dv.cert_readable_by_app_uid(
        "/c", run=lambda *a, **k: (_ for _ in ()).throw(OSError("boom"))) is None
    monkeypatch.setattr(dv.shutil, "which", lambda *_a: None)
    assert dv.cert_readable_by_app_uid("/c") is None            # no docker -> undetermined


def test_cert_probe_never_emits_key_bytes(monkeypatch, capsys):
    """Even if the probe container somehow emitted key material, none of it may reach the operator's
    screen or the return value: the verdict comes from the exit code alone."""
    monkeypatch.setattr(dv.shutil, "which", lambda *_a: "docker")
    secret = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----"
    seen = {}
    out = dv.cert_readable_by_app_uid(
        "/c", run=lambda cmd, **k: seen.update(cmd=cmd) or _Proc(0, secret, secret))
    assert out is True                                    # the verdict, never the bytes
    printed = capsys.readouterr()
    assert secret not in printed.out and secret not in printed.err
    script = seen["cmd"][-1]                              # and the container discards them at source
    assert ">/dev/null" in script and "head -c 1" in script


def test_apply_cert_owner_on_windows_repairs_via_container(monkeypatch):
    """openssl writes key.pem mode 600 owned by uid 0; on a Docker Desktop bind mount the host has
    no chown that can hand it to uid 10001, so the repair must run INSIDE a container - and the
    result must be verified, never assumed (the old code returned 'ok' without checking, which
    surfaced as an endless restart loop)."""
    monkeypatch.setattr(dv.os, "name", "nt")
    monkeypatch.setattr(dv.shutil, "which", lambda *_a: "docker")
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        joined = " ".join(cmd)
        if "chown" in joined:
            return _Proc(0)
        # unreadable until the chown has run
        repaired = any("chown" in " ".join(c) for c in calls[:-1])
        return _Proc(0) if repaired else _Proc(1)

    ok, msg = dv.apply_cert_owner("/certs", run=fake_run)
    assert ok is True and "re-owned" in msg
    assert any("chown 10001:10001" in " ".join(c) for c in calls)


def test_apply_cert_owner_on_windows_reports_failure_honestly(monkeypatch):
    monkeypatch.setattr(dv.os, "name", "nt")
    monkeypatch.setattr(dv.shutil, "which", lambda *_a: "docker")
    ok, msg = dv.apply_cert_owner("/certs", run=lambda *a, **k: _Proc(1))   # never readable
    assert ok is False and "PermissionError" in msg and "re-run setup" in msg


def test_setup_refuses_to_start_with_an_unreadable_key(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "_cert_pair_present", lambda *a, **k: True)
    monkeypatch.setattr(dv, "apply_cert_owner", lambda *a, **k: (False, "unreadable"))
    monkeypatch.setattr(dv, "cert_readable_by_app_uid", lambda *a, **k: False)
    started = []
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: started.append(1) or True)
    monkeypatch.setattr(tool, "_guard_db_secret", lambda env, **k: True)
    # Keep it hermetic: without these, REVERTING the gate makes this test fall through into the
    # real health poll (minutes of live docker traffic) instead of failing fast.
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: False)
    monkeypatch.setattr(tool, "_tail_logs", lambda *a, **k: False)
    with pytest.raises(SystemExit) as exc:
        tool.setup(argparse.Namespace(no_start=False, non_interactive=True))
    assert exc.value.code == 1 and started == [], \
        "an unreadable TLS key must fail BEFORE the start, not become a restart loop"


@pytest.mark.docker
@pytest.mark.skipif(shutil.which("docker") is None, reason="needs a live docker engine")
def test_cert_readability_probe_and_repair_roundtrip(tmp_path):
    """Live: a mode-600 root-owned key really IS unreadable to uid 10001, and the container-side
    repair really does fix it (the exact mechanism behind the reported restart loop)."""
    d = tmp_path / "certs"
    d.mkdir()
    mount = str(d).replace("\\", "/")
    pull = subprocess.run(["docker", "pull", "busybox"],
                          capture_output=True, text=True, timeout=300)
    if pull.returncode != 0:
        pytest.skip("cannot pull busybox: %s" % (pull.stderr or "").strip()[:200])
    seed = subprocess.run(
        ["docker", "run", "--rm", "-v", "%s:/c" % mount, "busybox", "sh", "-c",
         "echo c > /c/cert.pem; echo k > /c/key.pem; chmod 644 /c/cert.pem; chmod 600 /c/key.pem; "
         "chown 0:0 /c/cert.pem /c/key.pem"], capture_output=True, text=True, timeout=300)
    # The image is local by now. If the seed still fails, the permissions the assertions below
    # depend on were never set, and each of them would then be reading a directory that does not
    # reproduce the reported restart loop at all.
    assert seed.returncode == 0, (
        "could not seed the cert dir, so the unreadable-key state under test was never created: "
        "%s" % seed.stderr.strip()[:300])
    assert dv.cert_readable_by_app_uid(str(d)) is False, "a root-owned 0600 key must read as DENIED"
    assert dv._chown_certs_in_container(str(d)) is True
    assert dv.cert_readable_by_app_uid(str(d)) is True, "the container-side chown must fix it"


# --- the instant coupling stamp ---------------------------------------------------------------
def test_coupling_marker_verdict_confirms_only():
    env = dv.parse_env("\n".join(dv.build_env_lines(_reusable_env_cfg())))
    salt = dv.gen_salt()
    good = {"salt": salt, "sha256": dv.compute_coupling_fingerprint(env, salt)}
    stamp = {"dockvault_coupling": dv.COUPLING_STAMP_VERSION}
    assert dv.coupling_marker_verdict(dict(stamp, coupling=good), env) == "ok"
    # a stale/absent/garbled stamp is "unknown" (None) - never a refusal, because a rotated DB
    # password would otherwise lock the operator out of their own data.
    assert dv.coupling_marker_verdict(None, env) is None
    assert dv.coupling_marker_verdict({}, env) is None
    assert dv.coupling_marker_verdict(dict(stamp, coupling={"salt": salt, "sha256": "0" * 64}), env) is None
    other = dv.parse_env("\n".join(dv.build_env_lines(_reusable_env_cfg())))
    assert dv.coupling_marker_verdict(dict(stamp, coupling=good), other) is None


@pytest.mark.parametrize("version", [None, 1, True, "2", 2.0], ids=["none", "one", "a-bool", "a-text", "a-float"])
def test_a_stamp_written_before_the_key_was_checked_vouches_for_nothing(version):
    """A stamp vouches for the exact .env it was written for. Earlier versions wrote it after the database password
    alone had opened the database (version 1, or none), so it can vouch for a .env that shares the password and
    has another ENCRYPTION_KEY: such a stamp is not taken, only one written once the key check was read too."""
    env = dv.parse_env("\n".join(dv.build_env_lines(_reusable_env_cfg())))
    marker = dv.build_coupling_marker(env)
    assert marker["dockvault_coupling"] == dv.COUPLING_STAMP_VERSION == 2
    assert dv.coupling_marker_verdict(marker, env) == "ok"
    if version is None:
        del marker["dockvault_coupling"]
    else:
        marker["dockvault_coupling"] = version
    assert dv.coupling_marker_verdict(marker, env) is None


def test_an_earlier_versions_stamp_sends_the_guard_to_the_database_and_its_key_check(tmp_path):
    """The stamp an earlier version wrote for a .env whose password opens the database and whose ENCRYPTION_KEY is
    not the data's (never checked then) answered every later check: the .env went through. Now the guard starts the
    database, reads the key check, refuses that .env, and stamps nothing."""
    env = dv.parse_env("\n".join(dv.build_env_lines(_reusable_env_cfg())))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    old = dict(dv.build_coupling_marker(env), dockvault_coupling=1)
    starts, stamped = [], []
    ok = tool._guard_db_secret(env, exists_fn=lambda v: True, start_fn=lambda: starts.append(1) or True,
                               wait_fn=lambda: True, probe_fn=lambda *a: "ok", stop_fn=lambda: None,
                               marker_fn=lambda vol: old, stamp_fn=lambda vol, e: stamped.append(vol),
                               canary_fn=lambda e: "mismatch")
    assert ok is False and starts == [1] and stamped == []


def test_coupling_marker_carries_no_secret():
    env = dv.parse_env("\n".join(dv.build_env_lines(_reusable_env_cfg())))
    seen = {}
    dv.write_volume_coupling("vol", env, run=lambda cmd, **k: seen.update(cmd=cmd, kw=k) or _Proc(0))
    blob = " ".join(seen["cmd"]) + str(seen["kw"].get("input"))
    assert env["ENCRYPTION_KEY"] not in blob and env["VAULT_DB_PASSWORD"] not in blob
    assert '"sha256"' in seen["kw"]["input"], "the stamp is written over stdin, not argv"


def test_read_volume_coupling_soft_fails():
    assert dv.read_volume_coupling("v", run=lambda *a, **k: _Proc(1, "")) is None
    assert dv.read_volume_coupling("v", run=lambda *a, **k: _Proc(0, "not json")) is None
    assert dv.read_volume_coupling("v", run=lambda *a, **k: _Proc(0, "[1,2]")) is None
    assert dv.read_volume_coupling("v", run=lambda *a, **k: _Proc(0, '{"salt":"a"}')) == {"salt": "a"}
    assert dv.read_volume_coupling(
        "v", run=lambda *a, **k: (_ for _ in ()).throw(OSError("x"))) is None


def test_read_volume_coupling_never_creates_a_stray_volume():
    """`docker run -v <name>:...` CREATES a missing volume, so the stamp read must check existence
    first - the menu can ask about a set that has never been deployed."""
    cmds = []

    def run(cmd, **k):
        cmds.append(cmd)
        return _Proc(1, "") if "inspect" in cmd else _Proc(0, "{}")

    assert dv.read_volume_coupling("never-deployed", run=run) is None
    assert all("run" not in c for c in cmds), "no `docker run` may touch a volume that doesn't exist"


def test_stamped_volume_verifies_without_starting_the_database(tmp_path, capsys):
    """The reported pain: 'must I really wait 20-40s to learn whether this .env matches?' - a
    stamped set answers instantly and never touches the database."""
    env = dv.parse_env("\n".join(dv.build_env_lines(_reusable_env_cfg())))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    salt = dv.gen_salt()
    marker = {"dockvault_coupling": dv.COUPLING_STAMP_VERSION,
              "coupling": {"salt": salt, "sha256": dv.compute_coupling_fingerprint(env, salt)}}
    started = []
    ok = tool._guard_db_secret(
        env, exists_fn=lambda v: True,
        start_fn=lambda: started.append(1) or True, wait_fn=lambda: True,
        probe_fn=lambda *a: "ok", stop_fn=lambda: None,
        marker_fn=lambda vol: marker, stamp_fn=lambda vol, e: True)
    assert ok is True and started == [], "a stamped set must NOT start the database"
    assert "no database start needed" in capsys.readouterr().out


def test_live_probe_stamps_the_volume_so_the_next_check_is_instant(tmp_path):
    env = dv.parse_env("\n".join(dv.build_env_lines(_reusable_env_cfg())))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    stamped = []
    assert tool._guard_db_secret(
        env, exists_fn=lambda v: True, start_fn=lambda: True, wait_fn=lambda: True,
        probe_fn=lambda *a: "ok", stop_fn=lambda: None,
        marker_fn=lambda vol: None, stamp_fn=lambda vol, e: stamped.append(vol) or True) is True
    assert stamped == ["dockvault-vault_vault_pg_data"]


def test_a_mismatched_set_is_never_stamped(tmp_path):
    env = dv.parse_env("\n".join(dv.build_env_lines(_reusable_env_cfg())))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    stamped = []
    assert tool._guard_db_secret(
        env, exists_fn=lambda v: True, start_fn=lambda: True, wait_fn=lambda: True,
        probe_fn=lambda *a: "mismatch", stop_fn=lambda: None,
        marker_fn=lambda vol: None, stamp_fn=lambda vol, e: stamped.append(vol) or True) is False
    assert stamped == [], "only a CONFIRMED pairing may be stamped"


def test_unbuffer_stdout_is_best_effort():
    class _NoReconfigure:
        pass
    assert dv.unbuffer_stdout(_NoReconfigure()) is False       # never raises on an odd stdout
    assert dv.unbuffer_stdout(io.TextIOWrapper(io.BytesIO())) is True


# --- review follow-ups -------------------------------------------------------------------------
def _capture_stamp(env, salt=None):
    """Run the REAL writer and return the marker document it actually put in the volume."""
    seen = {}

    def run(cmd, **k):
        seen.update(cmd=cmd, kw=k)
        return _Proc(0, "")

    assert dv.write_volume_coupling("vol", env, salt=salt, run=run) is True
    return json.loads(seen["kw"]["input"])


def test_coupling_stamp_round_trips_writer_to_verdict():
    """The bug this test exists for: the writer emitted a FLAT {salt, sha256} document while the
    verifier read a NESTED {"coupling": {...}} one, so a stamp the tool wrote could never confirm
    anything and the whole 'instant' path was dead code - while every hand-built-marker test stayed
    green. Never hand-build the marker here: take whatever the writer actually produces."""
    env = dv.parse_env("\n".join(dv.build_env_lines(_reusable_env_cfg())))
    marker = _capture_stamp(env)
    assert dv.coupling_marker_verdict(marker, env) == "ok"
    other = dv.parse_env("\n".join(dv.build_env_lines(_reusable_env_cfg())))
    assert dv.coupling_marker_verdict(marker, other) is None


def test_coupling_stamp_round_trips_through_the_volume_reader():
    """Full chain: writer payload -> read_volume_coupling's parse -> verdict."""
    env = dv.parse_env("\n".join(dv.build_env_lines(_reusable_env_cfg())))
    payload = json.dumps(_capture_stamp(env))

    def run(cmd, **k):
        return _Proc(0, "") if "inspect" in cmd else _Proc(0, payload)

    assert dv.coupling_marker_verdict(dv.read_volume_coupling("vol", run=run), env) == "ok"


def test_setup_flow_uses_the_stamp_it_just_wrote(tmp_path, capsys):
    """End to end through the guard: the first check probes the DB and stamps; a second check with
    that same stamp in place is instant and never starts the database."""
    env = dv.parse_env("\n".join(dv.build_env_lines(_reusable_env_cfg())))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    store = {}
    hooks = dict(exists_fn=lambda v: True, wait_fn=lambda: True, probe_fn=lambda *a: "ok",
                 stop_fn=lambda: None,
                 marker_fn=lambda vol: store.get(vol),
                 stamp_fn=lambda vol, e: store.__setitem__(vol, dv.build_coupling_marker(e)) or True)
    starts = []
    assert tool._guard_db_secret(env, start_fn=lambda: starts.append(1) or True, **hooks) is True
    assert starts == [1] and store, "the first check must probe the live DB and leave a stamp"
    assert tool._guard_db_secret(env, start_fn=lambda: starts.append(1) or True, **hooks) is True
    assert starts == [1], "the second check must be answered by the stamp alone"
    assert "no database start needed" in capsys.readouterr().out


def test_write_volume_coupling_never_creates_a_stray_volume():
    cmds = []

    def run(cmd, **k):
        cmds.append(cmd)
        return _Proc(1, "") if "inspect" in cmd else _Proc(0, "")

    env = dv.parse_env("\n".join(dv.build_env_lines(_reusable_env_cfg())))
    assert dv.write_volume_coupling("never-deployed", env, run=run) is False
    assert all("run" not in c for c in cmds)


def test_undetermined_cert_probe_is_not_reported_as_denied(monkeypatch):
    """A stopped Docker engine must never be diagnosed as 'the key is unreadable - delete certs/':
    that talks an operator into destroying a bring-your-own or Let's Encrypt pair."""
    monkeypatch.setattr(dv.os, "name", "nt")
    monkeypatch.setattr(dv.shutil, "which", lambda *_a: "docker")
    ok, msg = dv.apply_cert_owner("/certs", run=lambda *a, **k: _Proc(125, "", "cannot connect"))
    assert ok is False
    assert "did not answer" in msg and "untouched" in msg
    assert "delete" not in msg.lower(), "undetermined must not carry destructive advice"
    # ...while a PROVEN denial still gets the actionable message.
    _, denied = dv.apply_cert_owner("/certs", run=lambda *a, **k: _Proc(1))
    assert "PermissionError" in denied


def test_docker_absent_leaves_certs_undetermined_not_denied(monkeypatch):
    monkeypatch.setattr(dv.os, "name", "nt")
    monkeypatch.setattr(dv.shutil, "which", lambda *_a: None)     # no docker at all
    ok, msg = dv.apply_cert_owner("/certs")
    assert ok is False and "did not answer" in msg and "delete" not in msg.lower()


def _cert_pair(tmp_path):
    certs = tmp_path / "certs"
    certs.mkdir()
    (certs / "cert.pem").write_text("cert", encoding="utf-8")
    (certs / "key.pem").write_text("key", encoding="utf-8")
    return certs


def _engine(engine, calls, chown_works=True):
    """`docker` as a POSIX host answers: `docker info` names the engine; the container's chown succeeds when
    `chown_works`; the app user's read succeeds once a chown has run."""
    def run(cmd, **kw):
        calls.append(cmd)
        joined = " ".join(cmd)
        if cmd[:2] == ["docker", "info"]:
            return _Proc(0, "name=seccomp,rootless" if engine == "rootless" else "name=seccomp")
        if "chown" in joined:
            return _Proc(0 if chown_works else 1)
        repaired = chown_works and any("chown" in " ".join(c) for c in calls[:-1])
        return _Proc(0) if repaired else _Proc(1)
    return run


@pytest.mark.skipif(os.name == "nt", reason="POSIX ownership and modes")
@pytest.mark.parametrize("engine", ["rootful", "rootless"])
def test_a_setup_not_run_as_root_re_owns_the_key_from_a_container_keeping_it_600(tmp_path, monkeypatch, engine):
    """The host's chown fails for a user who is not root (and is no use on a rootless engine): the key was made
    world-readable (644) at once, although a container, as Docker's root, could hand it to the app user and keep it
    600, as Windows already does. That is now tried first, and verified."""
    certs = _cert_pair(tmp_path)

    def no_chown(*a, **k):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(dv.os, "chown", no_chown)
    monkeypatch.setattr(dv.shutil, "which", lambda *_a: "docker")
    calls = []
    ok, msg = dv.apply_cert_owner(str(certs), run=_engine(engine, calls))
    assert ok is True and "not world-readable" in msg
    assert (os.stat(certs / "key.pem").st_mode & 0o777) == 0o600, "the key stays 600"
    assert (os.stat(certs).st_mode & 0o777) == 0o755, "the folder lets the container's user reach the files"
    assert any("chown 10001:10001" in " ".join(c) for c in calls)


@pytest.mark.skipif(os.name == "nt", reason="POSIX ownership and modes")
def test_the_key_is_made_world_readable_only_when_a_container_cannot_re_own_it_either(tmp_path, monkeypatch):
    certs = _cert_pair(tmp_path)

    def no_chown(*a, **k):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(dv.os, "chown", no_chown)
    monkeypatch.setattr(dv.shutil, "which", lambda *_a: "docker")
    ok, msg = dv.apply_cert_owner(str(certs), run=_engine("rootful", [], chown_works=False))
    assert ok is False and "world-readable (644)" in msg
    assert (os.stat(certs / "key.pem").st_mode & 0o777) == 0o644


_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"


def _whoami_answers(cmd, sid=_SID):
    """What whoami /user /fo csv /nh prints (None for any other command)."""
    if cmd[0].endswith("whoami.exe") and cmd[1:] == ["/user", "/fo", "csv", "/nh"]:
        return _Proc(0, '"corp\\operator","%s"\r\n' % sid if sid else "", "")
    return None


def _windows_backup(tmp_path, monkeypatch, icacls_ok=True):
    monkeypatch.setattr(dv.os, "name", "nt")
    monkeypatch.setenv("USERNAME", "operator")
    events = []
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: events.append(("run", cmd)) or _whoami_answers(cmd)
                        or _Proc(0 if icacls_ok or cmd[0] != dv.windows_system_tool("icacls.exe") else 5, "",
                                 "Access is denied." if not icacls_ok else ""))
    real_copy = dv._copy_secret
    monkeypatch.setattr(dv, "_copy_secret", lambda src, dst: events.append(("copy", os.path.basename(dst)))
                        or real_copy(src, dst))
    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: not name.endswith("_vault_brand"))
    monkeypatch.setattr(dv, "container_running", lambda name, **k: False)
    # os.name is "nt" here: no Path() (it would make a WindowsPath), plain strings only.
    monkeypatch.setattr(dv, "tar_volume", lambda vol, bundle, archive, **k: events.append(("tar", archive))
                        or _tgz(os.path.join(bundle, archive)) and True)
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(dict(_reusable_env_cfg(), volume_prefix="dvwin",
                                                                     deployment_id="w"))) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    return tool, events


def test_a_windows_backup_folder_is_restricted_to_the_user_before_anything_is_written(tmp_path, monkeypatch):
    """Only the bundle's env was restricted on Windows: on a folder outside the profile (a second drive), whose
    inherited ACL commonly lets every signed-in user read and change it, the database and keys archives were open
    to them. The folder is now restricted, inheritance off, before the env or any archive is written."""
    tool, events = _windows_backup(tmp_path, monkeypatch)
    backups = str(tmp_path / "b")
    tool._do_backup(tool._load_env(), argparse.Namespace(non_interactive=True, backup_dir=backups))
    bundle = os.path.join(backups, os.listdir(backups)[0])
    icacls = dv.windows_system_tool("icacls.exe")
    acl = [i for i, e in enumerate(events) if e[0] == "run" and e[1][0] == icacls and e[1][1] == bundle]
    assert acl, events
    cmd = events[acl[0]][1]
    assert "/inheritance:r" in cmd and "*%s:(OI)(CI)F" % _SID in cmd
    assert "BUILTIN\\Administrators:(OI)(CI)F" in cmd and "NT AUTHORITY\\SYSTEM:(OI)(CI)F" in cmd
    first_write = min(i for i, e in enumerate(events) if e[0] in ("copy", "tar"))
    assert acl[0] < first_write, "restricted before the env or any archive is written"


@pytest.mark.parametrize("who", ["a-domain-user", "the-system-account"])
def test_windows_access_is_granted_to_the_users_sid_never_to_a_bare_name(monkeypatch, who):
    """icacls looks a bare name up among the computer's own accounts first: a domain user with a same-named local
    account granted that account, and a run as SYSTEM has USERNAME set to the computer's account (COMPUTER$), so the
    backup failed or opened the folder to another account. The secrets file and the backup folder are granted to
    the SID whoami gives, which names the one account the process runs as."""
    monkeypatch.setattr(dv.os, "name", "nt")
    sid = _SID if who == "a-domain-user" else "S-1-5-18"
    monkeypatch.setenv("USERNAME", "operator" if who == "a-domain-user" else "HOST01$")
    monkeypatch.setenv("USERDOMAIN", "CORP" if who == "a-domain-user" else "WORKGROUP")
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: calls.append(cmd) or _whoami_answers(cmd, sid)
                        or _Proc(0, "", ""))
    assert dv.windows_user_grantee() == "*" + sid
    assert dv.restrict_folder_to_owner("D:\\backups\\b") is True
    assert _TIGHTEN_SECRET_FILE("C:\\vault\\.env") is True
    grants = [c[c.index("/grant:r") + 1] for c in calls if c[0] == dv.windows_system_tool("icacls.exe")]
    assert grants == ["*%s:(OI)(CI)F" % sid, "*%s:(R,W)" % sid]


def test_icacls_and_whoami_run_from_system32_never_by_their_bare_names(monkeypatch):
    """Windows looks a bare program name up in the folder of the program that starts it and in the current folder
    before System32, so an icacls.exe in the folder the tool is run from (a checkout, a download folder) would run
    in its place, with the folder and the file it is asked to restrict. Both tools run by their System32 path."""
    monkeypatch.setattr(dv.os, "name", "nt")
    monkeypatch.setenv("SystemRoot", "D:\\WinRoot")
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: calls.append(cmd) or _whoami_answers(cmd)
                        or _Proc(0, "", ""))
    assert dv.restrict_folder_to_owner("D:\\backups\\b") is True
    assert _TIGHTEN_SECRET_FILE("C:\\vault\\.env") is True
    system32 = os.path.join("D:\\WinRoot", "System32")
    assert [c[0] for c in calls] == [os.path.join(system32, "whoami.exe"), os.path.join(system32, "icacls.exe")] * 2


# --- on a real Windows host (the Windows lane runs these; elsewhere they are skipped) --------------------------
_ON_WINDOWS = pytest.mark.skipif(os.name != "nt", reason="needs a real Windows host")


def _acl_entries(path):
    """The access entries icacls lists for `path` (by its System32 path), one per line, as icacls prints them."""
    r = subprocess.run([dv.windows_system_tool("icacls.exe"), str(path)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    lines = [line.strip() for line in r.stdout.splitlines() if line.strip()]
    first = lines[0][len(str(path)):].strip() if lines and lines[0].startswith(str(path)) else None
    return [e for e in ([first] if first else []) + lines[1:-1] if e]


@_ON_WINDOWS
def test_on_windows_icacls_and_whoami_are_the_ones_in_system32():
    for name in ("icacls.exe", "whoami.exe"):
        assert os.path.isfile(dv.windows_system_tool(name)), name
    assert dv.windows_user_grantee().startswith("*S-1-"), "the grant names the account by its SID"


@_ON_WINDOWS
def test_on_windows_a_restricted_folder_and_a_tightened_file_leave_only_the_user_system_and_administrators(tmp_path):
    """A backup folder made where every signed-in user may read and change what is made (a second drive, a share) is
    restricted to this user, SYSTEM and Administrators, and so is what is written inside it and a secret file
    tightened there: nothing from where they were made stays. OWNER RIGHTS may stay on the folder where Windows put
    it there when the folder was made (as it does on a folder Python makes private): it grants the folder's owner,
    this user or Administrators, and nobody else."""
    icacls = dv.windows_system_tool("icacls.exe")
    shared = tmp_path / "shared"
    shared.mkdir()
    r = subprocess.run([icacls, str(shared), "/grant", "*S-1-5-32-545:(OI)(CI)M", "*S-1-1-0:(OI)(CI)RX",
                        "*S-1-5-11:(OI)(CI)RX"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    wide = " ".join(_acl_entries(shared)).lower()
    assert "\\users:" in wide and "everyone" in wide and "authenticated users" in wide, wide
    me = subprocess.run([dv.windows_system_tool("whoami.exe")], capture_output=True, text=True,
                        timeout=15).stdout.strip().lower()
    assert "\\" in me, me
    folder = shared / "bundle"
    folder.mkdir()
    assert dv.restrict_folder_to_owner(str(folder)) is True
    (folder / "inside.txt").write_text("x", encoding="utf-8")
    secret = shared / "secret.env"
    secret.write_text("A=1\n", encoding="utf-8")
    assert _TIGHTEN_SECRET_FILE(str(secret)) is True
    for path in (folder, folder / "inside.txt", secret):
        entries = _acl_entries(path)
        names = [e.split(":(")[0].lower() for e in entries]
        assert len(names) == len(set(names)), entries
        assert {me, "nt authority\\system", "builtin\\administrators"} <= set(names), (me, entries)
        assert set(names) <= {me, "nt authority\\system", "builtin\\administrators", "owner rights"}, (me, entries)
        text = " ".join(entries).lower()
        assert "everyone" not in text and "\\users:" not in text and "authenticated users" not in text, entries


@_ON_WINDOWS
def test_on_windows_secret_files_are_written_byte_for_byte(tmp_path):
    """The secret files are written through file descriptors opened with os.open: a text-mode write would turn each
    line end into CR LF, and a .env copied or restored would grow a CR on every line. Each comes back as written."""
    data = b"ENCRYPTION_KEY=k\nVAULT_DB_PASSWORD=p\n"
    (tmp_path / ".env").write_bytes(data)
    dv._copy_secret(str(tmp_path / ".env"), str(tmp_path / "env"))
    assert (tmp_path / "env").read_bytes() == data
    dv.write_kept_key(str(tmp_path / "kept"), "a-key")
    assert (tmp_path / "kept").read_bytes() == b"a-key\n"
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    kept = tool._keep_env_copy("dvwinbytes", data)
    assert Path(kept).read_bytes() == data
    tool._atomic_write_secret(str(tmp_path / "atomic"), "A=1\nB=2\n")
    assert (tmp_path / "atomic").read_bytes() == b"A=1\nB=2\n"


def test_on_windows_a_file_is_synced_through_a_handle_that_may_write(tmp_path, monkeypatch):
    """Windows' fsync refuses a handle opened read-only (EBADF): the old AUDIT_CHAIN_KEY that a key change, or a
    restore of a backup taken during one, keeps beside .env could not be written there at all (write_kept_key removed
    it again and failed). It is synced through a handle opened for writing; nothing is written through it."""
    path = str(tmp_path / "kept")
    with open(path, "wb") as f:
        f.write(b"a-key\n")
    want = os.O_RDWR | getattr(os, "O_BINARY", 0)
    real_open, opened = os.open, []
    monkeypatch.setattr(dv.os, "name", "nt")
    monkeypatch.setattr(dv.os, "open", lambda p, flags, *a: opened.append((p, flags)) or real_open(p, flags, *a))
    dv.sync_to_disk(path)
    assert opened == [(path, want)]
    with open(path, "rb") as f:
        assert f.read() == b"a-key\n"


@_ON_WINDOWS
def test_on_windows_a_docker_child_starts_in_a_group_of_its_own_with_no_console():
    r = subprocess.run([sys.executable, "-c", "print('ran')"], capture_output=True, text=True, timeout=60,
                       stdin=subprocess.DEVNULL, **dv.own_session_kwargs())
    assert (r.returncode, r.stdout.strip()) == (0, "ran")


# --- the Let's Encrypt renewal hook is Linux's --------------------------------------------------------------

@pytest.mark.parametrize("platform", ["darwin", "freebsd14", "win32"])
def test_lets_encrypt_automation_is_refused_off_linux_before_certbot_runs(tmp_path, monkeypatch, platform):
    """The renewal hook needs the stat -c and mv -T of GNU coreutils or BusyBox: on macOS (and the BSDs) it would
    stop at each renewal before it deployed the certificate, which would then expire. Refused there, before certbot
    runs, saying what to use instead."""
    monkeypatch.setattr(dv.sys, "platform", platform)
    ok, msg = dv.obtain_letsencrypt_cert(str(tmp_path / "certs"), "vault.example.test", "ops@example.test",
                                         str(tmp_path), "vault", run=lambda *a, **k: pytest.fail("certbot ran"))
    assert ok is False
    assert "Let's Encrypt automation is Linux-only here" in msg and "the stat -c and mv -T" in msg
    assert "--cert-mode byo" in msg
    assert not (tmp_path / "certs").exists()


@pytest.mark.parametrize("platform", ["darwin", "freebsd14"])
def test_a_renewal_hook_off_linux_is_left_as_it_is(tmp_path, monkeypatch, platform):
    """Rewriting an earlier version's hook there would put in the hook that stops at each renewal."""
    monkeypatch.setattr(dv.sys, "platform", platform)
    hook = tmp_path / "dockvault-vault.sh"
    old = '#!/bin/bash\nCD=%s\nLIVE=/etc/letsencrypt/live/x\ndocker compose up -d\n' % (tmp_path / "certs")
    hook.write_text(old, encoding="utf-8")
    outcome, said = dv.refresh_renewal_hook(str(tmp_path), str(tmp_path / "certs"), "vault", owners=(0,),
                                            hook=str(hook), is_root=True)
    assert outcome == "unsupported" and hook.read_text(encoding="utf-8") == old
    assert "was left as it is: this version writes it on Linux only" in said


@pytest.mark.parametrize("answer, env, grantee", [
    ("", {"USERNAME": "operator", "USERDOMAIN": "CORP"}, "CORP\\operator"),
    ("", {"USERNAME": "operator"}, "operator"),
    ("", {}, None),
    ('"corp\\operator","not a sid"', {"USERNAME": "operator", "USERDOMAIN": "CORP"}, "CORP\\operator"),
])
def test_without_a_sid_from_whoami_the_grant_names_the_domain_too(monkeypatch, answer, env, grantee):
    monkeypatch.setattr(dv.os, "name", "nt")
    for name in ("USERNAME", "USERDOMAIN"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: _Proc(0, answer, ""))
    assert dv.windows_user_grantee() == grantee
    assert dv.restrict_folder_to_owner("D:\\backups\\b") is (grantee is not None)


def test_a_windows_backup_whose_folder_cannot_be_restricted_writes_nothing(tmp_path, monkeypatch, capsys):
    tool, events = _windows_backup(tmp_path, monkeypatch, icacls_ok=False)
    backups = str(tmp_path / "b")
    with pytest.raises(SystemExit):
        tool._do_backup(tool._load_env(), argparse.Namespace(non_interactive=True, backup_dir=backups))
    assert not [e for e in events if e[0] in ("copy", "tar")]
    assert os.listdir(backups) == [], "no bundle is left behind"
    assert "could not restrict the backup folder" in " ".join(capsys.readouterr().out.split())


def test_tail_logs_reports_whether_anything_was_shown(tmp_path, monkeypatch, capsys):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: _Proc(0, "   \n  "))
    assert tool._tail_logs("vault") is False, "empty output must not count as 'logs shown'"
    assert "end of logs" not in capsys.readouterr().out
    monkeypatch.setattr(dv.subprocess, "run", lambda cmd, **k: _Proc(0, "boom"))
    assert tool._tail_logs("vault") is True


def test_tail_logs_falls_back_to_the_whole_stack(tmp_path, monkeypatch):
    """A build failure never creates the named container, so a per-service tail is empty - fall back
    to the stack rather than printing nothing."""
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    cmds = []

    def run(cmd, **k):
        cmds.append(cmd)
        return _Proc(0, "") if "vault-api" in cmd else _Proc(0, "stack-wide failure")

    monkeypatch.setattr(dv.subprocess, "run", run)
    assert tool._tail_logs("vault-api") is True
    assert len(cmds) == 2 and "vault-api" not in cmds[1]


def test_setup_does_not_claim_logs_are_above_when_there_are_none(tmp_path, monkeypatch, capsys):
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n", encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "_cert_pair_present", lambda *a, **k: True)
    monkeypatch.setattr(dv, "apply_cert_owner", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "cert_readable_by_app_uid", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_guard_db_secret", lambda env, **k: True)
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: False)
    monkeypatch.setattr(tool, "_tail_logs", lambda *a, **k: False)      # nothing to show
    with pytest.raises(SystemExit):
        tool.setup(argparse.Namespace(no_start=False, non_interactive=True))
    out = capsys.readouterr().out
    assert "log lines are above" not in out and "docker output above" in out


# ---------------------------------------------------------------------------
# Storage limit (MAX_STORAGE_GB): the deployment ceiling an administrator can then tune
# downward from inside the vault. The tool's job is to report the two numbers that matter
# (what is stored, what the disk holds) and to refuse a limit that would strand stored files.
# ---------------------------------------------------------------------------

def _storage_tool(tmp_path, monkeypatch, stored=None, capacity=None, env_extra=""):
    (tmp_path / ".env").write_text(
        "\n".join(dv.build_env_lines(_reusable_env_cfg())) + "\n" + env_extra, encoding="utf-8")
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_stored_bytes", lambda: stored)
    monkeypatch.setattr(tool, "_volume_capacity", lambda: capacity)
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (False, "no engine"))
    return tool


@pytest.mark.parametrize("raw,expected", [
    ("50", 50.0), ("'50'", 50.0), ("-1", -1.0), ("0", 0.0), ("2.5", 2.5),
    ("", None), ("   ", None), (None, None), ("unlimited", None),
])
def test_parse_max_storage_gb(raw, expected):
    assert dv.parse_max_storage_gb(raw) == expected


@pytest.mark.parametrize("value,expected", [
    (0, "0 B"), (900, "900 B"), (1024, "1.00 KB"), (1024 ** 2, "1.00 MB"),
    (dv.GIB, "1.00 GB"), (20 * dv.GIB, "20 GB"), (None, "0 B"),
])
def test_dockvault_format_bytes(value, expected):
    assert dv.format_bytes(value) == expected


def test_storage_limit_problem_allows_unlimited_and_a_roomy_limit():
    assert dv.storage_limit_problem(-1, 5 * dv.GIB) is None
    assert dv.storage_limit_problem(10, 5 * dv.GIB) is None
    assert dv.storage_limit_problem(5, 5 * dv.GIB) is None      # exactly what is stored


def test_storage_limit_problem_refuses_stranding_stored_files():
    reason = dv.storage_limit_problem(1, 5 * dv.GIB)
    assert reason and "already stored" in reason


@pytest.mark.parametrize("bad", [None, -2, -0.5])
def test_storage_limit_problem_refuses_nonsense(bad):
    assert dv.storage_limit_problem(bad, 0) is not None


def test_storage_limit_problem_without_a_usage_reading_cannot_refuse():
    """A stopped deployment reports no stored bytes; the tool must still let an operator set a
    limit rather than blocking on a number it cannot obtain."""
    assert dv.storage_limit_problem(1, None) is None


def test_storage_is_a_menu_entry_and_a_subcommand():
    assert "storage" in {key for key, _ in dv.MENU}
    args = dv.build_parser().parse_args(["storage", "--set-gb", "42", "--non-interactive"])
    assert args.command == "storage" and args.set_gb == 42.0 and args.non_interactive is True


def test_storage_show_only_reports_and_writes_nothing(tmp_path, monkeypatch, capsys):
    tool = _storage_tool(tmp_path, monkeypatch, stored=3 * dv.GIB,
                         capacity=(3 * dv.GIB, 97 * dv.GIB, 100 * dv.GIB),
                         env_extra="MAX_STORAGE_GB=50\n")
    before = (tmp_path / ".env").read_text(encoding="utf-8")
    tool.storage(argparse.Namespace(set_gb=None, non_interactive=True, no_restart=False))
    out = capsys.readouterr().out
    assert "current limit: 50 GB" in out
    assert "3.00 GB" in out                       # what is stored
    assert "100 GB" in out                        # what the disk holds
    assert (tmp_path / ".env").read_text(encoding="utf-8") == before


def test_storage_set_writes_the_env_and_leaves_the_stack_alone_with_no_restart(tmp_path, monkeypatch):
    tool = _storage_tool(tmp_path, monkeypatch, stored=0)
    recreated = []
    monkeypatch.setattr(tool, "_recreate_stack", lambda build: recreated.append(build) or True)
    tool.storage(argparse.Namespace(set_gb=25, non_interactive=True, no_restart=True))
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert env["MAX_STORAGE_GB"] == "25"
    assert recreated == []


def test_storage_set_recreates_without_building(tmp_path, monkeypatch):
    """An env-only change must never rebuild — that would clobber a pulled release image."""
    tool = _storage_tool(tmp_path, monkeypatch, stored=0)
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    recreated = []
    monkeypatch.setattr(tool, "_recreate_stack", lambda build: recreated.append(build) or True)
    tool.storage(argparse.Namespace(set_gb=8, non_interactive=True, no_restart=False))
    assert recreated == [False]


def test_storage_refuses_a_limit_below_what_is_stored(tmp_path, monkeypatch):
    tool = _storage_tool(tmp_path, monkeypatch, stored=9 * dv.GIB)
    before = (tmp_path / ".env").read_text(encoding="utf-8")
    with pytest.raises(SystemExit):
        tool.storage(argparse.Namespace(set_gb=2, non_interactive=True, no_restart=True))
    assert (tmp_path / ".env").read_text(encoding="utf-8") == before


def test_storage_warns_but_allows_a_limit_larger_than_the_disk(tmp_path, monkeypatch, capsys):
    """A volume can be grown under a running deployment, so an over-provisioned limit is an
    operator's decision to make — with a warning, not a refusal."""
    tool = _storage_tool(tmp_path, monkeypatch, stored=0,
                         capacity=(0, 10 * dv.GIB, 10 * dv.GIB))
    tool.storage(argparse.Namespace(set_gb=500, non_interactive=True, no_restart=True))
    assert "Warning" in capsys.readouterr().out
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["MAX_STORAGE_GB"] == "500"


def test_storage_reads_the_legacy_key_and_migrates_the_limit_onto_the_new_one(tmp_path, monkeypatch, capsys):
    tool = _storage_tool(tmp_path, monkeypatch, stored=0, env_extra="PLAN_MAX_STORAGE_GB=30\n")
    tool.storage(argparse.Namespace(set_gb=None, non_interactive=True, no_restart=True))
    assert "current limit: 30 GB" in capsys.readouterr().out

    tool.storage(argparse.Namespace(set_gb=40, non_interactive=True, no_restart=True))
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    # The two keys must never disagree afterwards: the new one carries the limit, the old one is
    # neutralised rather than deleted (an operator may still be looking for it).
    assert env["MAX_STORAGE_GB"] == "40" and env["PLAN_MAX_STORAGE_GB"] == "-1"


def test_setup_writes_the_storage_ceiling_only_when_asked():
    cfg = _reusable_env_cfg()
    assert not [l for l in dv.build_env_lines(cfg) if l.startswith("MAX_STORAGE_GB")]
    cfg["max_storage_gb"] = 64
    assert "MAX_STORAGE_GB=64" in dv.build_env_lines(cfg)


def test_setup_accepts_the_storage_flag():
    args = dv.build_parser().parse_args(["setup", "--non-interactive", "--max-storage-gb", "64"])
    assert args.max_storage_gb == 64.0


def test_a_fresh_volume_set_keeps_the_configured_ceiling():
    """'Volumes -> new' authors a fresh .env for the SAME deployment; silently reverting its
    storage ceiling to unlimited would quietly widen what the deployment may store."""
    cfg = dv.new_set_config({"MAX_STORAGE_GB": "64"}, "prefix-1", "dep-1")
    assert cfg["max_storage_gb"] == 64.0
    assert "MAX_STORAGE_GB=64" in dv.build_env_lines({**cfg, "server_name": "localhost"})


def test_setup_writes_the_free_space_floor_only_when_asked_and_a_fresh_set_keeps_it():
    """MIN_FREE_SPACE_GB: the app's own default (the larger of 2 GB and 5% of the volume, never more than half of it
    nor more than 20 GB) unless the operator chose a value at setup (--min-free-space-gb), and kept across a fresh
    volume set of the same deployment."""
    from app.core.config import Settings
    cfg = _reusable_env_cfg()
    assert not [ln for ln in dv.build_env_lines(cfg) if ln.startswith("MIN_FREE_SPACE_GB")]
    for given, written in ((0, "MIN_FREE_SPACE_GB=0"), (25, "MIN_FREE_SPACE_GB=25"), (2.5, "MIN_FREE_SPACE_GB=2.5")):
        assert written in dv.build_env_lines(dict(cfg, min_free_space_gb=given))
        assert Settings(min_free_space_gb=written.split("=", 1)[1]).min_free_space_gb == float(given)
    args = dv.build_parser().parse_args(["setup", "--non-interactive", "--min-free-space-gb", "10"])
    assert args.min_free_space_gb == 10.0
    assert dv.build_parser().parse_args(["setup", "--non-interactive"]).min_free_space_gb is None
    kept = dv.new_set_config({"MIN_FREE_SPACE_GB": "0"}, "prefix-1", "dep-1")
    assert kept["min_free_space_gb"] == 0.0
    assert "MIN_FREE_SPACE_GB=0" in dv.build_env_lines({**kept, "server_name": "localhost"})
    assert dv.new_set_config({}, "prefix-1", "dep-1")["min_free_space_gb"] is None
    assert Settings.model_fields["min_free_space_gb"].default == -1


FLOOR_PROMPT = "Free space the storage volume keeps, in GB"


def _interactive_setup(tmp_path, monkeypatch, floor_answers, **flags):
    """Interactive setup's config with every other question at its default; the floor's question answered from
    ``floor_answers``. Returns the config, how often the floor was asked, and the MIN_FREE_SPACE_GB lines written."""
    answers, asked = iter(floor_answers), []

    def ask(prompt, pal, default=None):
        if prompt.startswith(FLOOR_PROMPT):
            asked.append(prompt)
            return next(answers)
        return "vault.example.com" if prompt.startswith("Public DNS name") else (default or "")

    monkeypatch.setattr(dv, "ask", ask)
    monkeypatch.setattr(dv, "ask_secret", lambda prompt, pal: "Strong-Pass-1234")
    monkeypatch.setattr(dv, "confirm", lambda prompt, pal, default=True: False)
    monkeypatch.setattr(dv, "prompt_free_port", lambda pal, label, default: default)
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_resolve_setup_image", lambda *a, **k: "dockvault-vault:latest")
    cfg = tool._collect_setup_config(argparse.Namespace(non_interactive=False, **flags))
    return cfg, len(asked), [ln for ln in dv.build_env_lines(cfg) if ln.startswith("MIN_FREE_SPACE_GB")]


@pytest.mark.parametrize("answers, value, lines", [
    ([""], None, []),                                        # the application's default, nothing written
    (["0"], 0.0, ["MIN_FREE_SPACE_GB=0"]),                  # off
    (["abc", "inf", "12.5"], 12.5, ["MIN_FREE_SPACE_GB=12.5"]),
    (["nan", "ten", "40"], 40.0, ["MIN_FREE_SPACE_GB=40"]),
    (["abc", ""], None, []),
])
def test_interactive_setup_asks_for_the_free_space_floor_until_it_gets_one(tmp_path, monkeypatch, answers, value,
                                                                          lines):
    """Setup asks how much free space the storage volume keeps, as it asks for the other settings a deployment starts
    with, and again until it is given a number of GB or nothing (a blank leaves the application's default, and
    nothing is written). inf and nan are no answer: the application would read them as its default, and they cannot
    be written."""
    cfg, asked, written = _interactive_setup(tmp_path, monkeypatch, answers)
    assert asked == len(answers)
    assert cfg["min_free_space_gb"] == value and written == lines


def test_the_free_space_floor_is_not_asked_when_a_flag_gives_it_or_setup_runs_unattended(tmp_path, monkeypatch):
    cfg, asked, written = _interactive_setup(tmp_path, monkeypatch, [], min_free_space_gb=30.0)
    assert asked == 0 and written == ["MIN_FREE_SPACE_GB=30"]
    monkeypatch.setattr(dv, "ask", lambda *a, **k: pytest.fail("an unattended setup asked something"))
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_resolve_setup_image", lambda *a, **k: "dockvault-vault:latest")
    cfg = tool._collect_setup_config(argparse.Namespace(non_interactive=True, server_name="vault.example.com",
                                                        admin_password="Strong-Pass-1234"))
    assert cfg["min_free_space_gb"] is None


@pytest.mark.parametrize("given", ["inf", "-inf", "nan", "Infinity"])
def test_a_free_space_floor_that_is_not_a_finite_number_is_not_written(tmp_path, monkeypatch, given):
    """argparse's float takes 'inf' and 'nan', and an .env may carry them: writing either raised in format_gb_value,
    so setup (or a fresh volume set) stopped with a traceback. Neither is written: the application reads both as its
    default, and that default then applies."""
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_resolve_setup_image", lambda *a, **k: "dockvault-vault:latest")
    parsed = dv.build_parser().parse_args(["setup", "--non-interactive", "--min-free-space-gb=" + given])
    args = argparse.Namespace(non_interactive=True, server_name="vault.example.com",
                              admin_password="Strong-Pass-1234", min_free_space_gb=parsed.min_free_space_gb)
    cfg = tool._collect_setup_config(args)
    assert cfg["min_free_space_gb"] is None
    assert not [ln for ln in dv.build_env_lines(cfg) if ln.startswith("MIN_FREE_SPACE_GB")]
    fresh = dv.new_set_config({"MIN_FREE_SPACE_GB": given}, "prefix-1", "dep-1")
    assert fresh["min_free_space_gb"] is None
    assert not [ln for ln in dv.build_env_lines({**fresh, "server_name": "localhost"})
                if ln.startswith("MIN_FREE_SPACE_GB")]
    # A number is still written as it was given, 0 (off) included.
    for value, line in (("0", "MIN_FREE_SPACE_GB=0"), ("'7.5'", "MIN_FREE_SPACE_GB=7.5"),
                        ("-1", "MIN_FREE_SPACE_GB=-1")):
        kept = dv.new_set_config({"MIN_FREE_SPACE_GB": value}, "prefix-1", "dep-1")
        assert line in dv.build_env_lines({**kept, "server_name": "localhost"})


# The transfer ceiling (MAX_CONCURRENT_TRANSFERS and the two queue settings beside it). It is a
# memory ceiling in the same sense MAX_STORAGE_GB is a disk one, so it is handled on the same
# terms: written only when the deployment has a value, and carried across a fresh volume set.


# The parsers must agree with TransferAdmission.__init__, which clamps rather than rejects:
# max(1, int(limit)), max(0, int(max_waiting)), max(0.0, float(wait_seconds)). A parser that
# DROPPED an out-of-range value would carry it forward as "unset", i.e. the default -- so a
# deployment pinned to the tightest possible ceiling would silently come back at sixteen.


@pytest.mark.parametrize("raw,expected", [
    ("16", 16), ("  8  ", 8), ("'4'", 4), ('"2"', 2), ("8.0", 8),
    ("0", 1), ("-3", 1),                     # the application reads these as one; so must the tool
    ("", None), (None, None), ("many", None), ("inf", None), ("nan", None),
])
def test_parse_transfer_limit(raw, expected):
    assert dv.parse_transfer_limit(raw) == expected


@pytest.mark.parametrize("raw,expected", [
    ("32", 32), ("0", 0), ("-1", 0), ("", None), ("lots", None), ("Infinity", None),
])
def test_parse_transfer_queue(raw, expected):
    """Zero is a real choice here -- refuse at once rather than queue -- and negatives read as it."""
    assert dv.parse_transfer_queue(raw) == expected


@pytest.mark.parametrize("raw,expected", [
    ("20", 20), ("2.5", 2.5), ("'30'", 30), ("0", 0), ("-5", 0),
    ("", None), ("soon", None), ("inf", None), ("-inf", None), ("nan", None),
])
def test_parse_transfer_wait(raw, expected):
    """A whole number comes back whole: '20' should not be written back as '20.0'."""
    assert dv.parse_transfer_wait(raw) == expected


@pytest.mark.parametrize("parser", ["parse_transfer_limit", "parse_transfer_queue",
                                    "parse_transfer_wait"])
@pytest.mark.parametrize("hostile", ["inf", "-inf", "nan", "Infinity", "1e400"])
def test_a_hand_edited_env_cannot_crash_the_tool(parser, hostile):
    """These read a file a person may have edited. Every sibling parser in the tool tolerates
    nonsense by returning None; a non-finite float used to escape as OverflowError instead and
    abort the fresh-volume-set flow with a traceback."""
    assert getattr(dv, parser)(hostile) is None


def test_the_carried_settings_are_what_the_deployment_was_running():
    """What the tool writes must be what the running deployment was already doing, value for value.

    Checked against the real path a value takes -- the settings layer, then the gate -- rather than
    against a table or against the gate alone. A value the settings layer rejects is one the
    application will not start with, and reporting a number for it would be a wrong answer of a
    different kind than reporting the wrong number.
    """
    import pydantic
    from app.core.config import Settings
    from app.core.transfer_admission import TransferAdmission

    def running(**env):
        """What a deployment configured this way would actually apply, or None if it won't boot."""
        try:
            settings = Settings(**env)
        except pydantic.ValidationError:
            return None
        gate = TransferAdmission(
            limit=settings.max_concurrent_transfers,
            max_waiting=settings.max_queued_transfers,
            wait_seconds=settings.transfer_queue_wait_seconds)
        return gate.stats()

    for raw in ("0", "-3", "1", "4", "16"):
        applied = running(max_concurrent_transfers=raw)
        assert applied is not None, f"MAX_CONCURRENT_TRANSFERS={raw} should still boot"
        assert dv.parse_transfer_limit(raw) == applied["limit"], (
            f"MAX_CONCURRENT_TRANSFERS={raw} runs as {applied['limit']} but the tool would carry "
            f"{dv.parse_transfer_limit(raw)}")

    for raw in ("0", "32", "-1"):
        applied = running(max_queued_transfers=raw)
        assert applied is not None, f"MAX_QUEUED_TRANSFERS={raw} should still boot"
        assert dv.parse_transfer_queue(raw) == applied["max_waiting"]

    # Including the hour ceiling: an operator who asked for two hours is running one, and the tool
    # must say one rather than repeat what the .env claims.
    for raw in ("0", "20", "2.5", "7200"):
        applied = running(transfer_queue_wait_seconds=raw)
        assert applied is not None, f"TRANSFER_QUEUE_WAIT_SECONDS={raw} should still boot"
        assert dv.parse_transfer_wait(raw) == applied["wait_seconds"], (
            f"TRANSFER_QUEUE_WAIT_SECONDS={raw} runs as {applied['wait_seconds']} but the tool "
            f"would carry {dv.parse_transfer_wait(raw)}")

    assert dv.TRANSFER_WAIT_CEILING_SECONDS == TransferAdmission.MAX_WAIT_SECONDS, (
        "the tool's copy of the wait ceiling has drifted from the application's")


def test_a_value_the_application_will_not_start_with_is_not_carried_as_a_number():
    """The tool must not paper over a setting that stops the deployment booting.

    A fractional or exponential ceiling reads fine as a float and is rejected by the settings
    layer, so the deployment does not start at all. Carrying a rounded number for it would author
    an .env that looks different from the one the operator had, without fixing anything.
    """
    import pydantic
    from app.core.config import Settings

    for raw in ("4.7", "1e3"):
        try:
            Settings(max_concurrent_transfers=raw)
        except pydantic.ValidationError:
            continue
        pytest.fail(f"the settings layer now accepts {raw!r}; this test's premise is stale")


def test_the_limits_menu_can_read_and_change_the_transfer_ceiling():
    """The rule is that a setting the application reads is a setting this tool can write.

    The ceiling is reported beside the storage limit -- the two answer the same question about how
    big a deployment may get, one in disk and one in memory -- and is changed from the same place.
    """
    args = dv.build_parser().parse_args(["storage", "--non-interactive", "--set-transfers", "4"])
    assert dv.parse_transfer_limit(args.set_transfers) == 4

    label = dict(dv.MENU)["storage"]
    assert "transfer" in label.lower(), (
        f"the menu does not mention transfers, so nobody will find the setting there: {label!r}")


def test_the_transfer_flags_survive_argparse():
    """These parsers read two sources, and one of them does not hand them strings.

    argparse types these flags as int and float, so a parser that assumes text raises on every
    one of them -- and a parser that treats "no value" as falsiness turns `--max-concurrent-
    transfers 0` into "unset", which is the default of sixteen: the widening the carry-forward
    exists to prevent, reintroduced through the flag beside it.
    """
    args = dv.build_parser().parse_args([
        "setup", "--non-interactive",
        "--max-concurrent-transfers", "4",
        "--max-queued-transfers", "0",
        "--transfer-queue-wait-seconds", "2.5",
    ])
    assert dv.parse_transfer_limit(args.max_concurrent_transfers) == 4
    assert dv.parse_transfer_queue(args.max_queued_transfers) == 0
    assert dv.parse_transfer_wait(args.transfer_queue_wait_seconds) == 2.5

    tightest = dv.build_parser().parse_args(
        ["setup", "--non-interactive", "--max-concurrent-transfers", "0"])
    assert dv.parse_transfer_limit(tightest.max_concurrent_transfers) == 1, (
        "a ceiling of zero was read as unset, so the deployment would come up at the default")

    unset = dv.build_parser().parse_args(["setup", "--non-interactive"])
    assert dv.parse_transfer_limit(unset.max_concurrent_transfers) is None
    assert dv.parse_transfer_queue(unset.max_queued_transfers) is None
    assert dv.parse_transfer_wait(unset.transfer_queue_wait_seconds) is None


def test_setup_writes_the_transfer_ceiling_only_when_asked():
    cfg = _reusable_env_cfg()
    assert not [l for l in dv.build_env_lines(cfg) if l.startswith("MAX_CONCURRENT_TRANSFERS")]
    cfg["max_concurrent_transfers"] = 4
    assert "MAX_CONCURRENT_TRANSFERS=4" in dv.build_env_lines(cfg)


def test_setup_accepts_the_transfer_ceiling_flag():
    args = dv.build_parser().parse_args(
        ["setup", "--non-interactive", "--max-concurrent-transfers", "4"])
    assert args.max_concurrent_transfers == 4


def test_a_fresh_volume_set_keeps_the_configured_transfer_ceiling():
    """An operator who lowered the ceiling to fit the machine's memory should not find it back at
    the default because they took a fresh volume set -- on a small machine that is the difference
    between a deployment that sheds load and one that is killed for using too much."""
    cfg = dv.new_set_config({
        "MAX_CONCURRENT_TRANSFERS": "4",
        "MAX_QUEUED_TRANSFERS": "0",
        "TRANSFER_QUEUE_WAIT_SECONDS": "5",
    }, "prefix-1", "dep-1")
    assert cfg["max_concurrent_transfers"] == 4
    assert cfg["max_queued_transfers"] == 0
    assert cfg["transfer_queue_wait_seconds"] == 5

    lines = dv.build_env_lines({**cfg, "server_name": "localhost"})
    assert "MAX_CONCURRENT_TRANSFERS=4" in lines
    assert "MAX_QUEUED_TRANSFERS=0" in lines          # zero is carried, not treated as unset
    assert "TRANSFER_QUEUE_WAIT_SECONDS=5" in lines


def test_a_fresh_volume_set_says_nothing_when_the_ceiling_was_never_configured():
    """The common case: an .env that never mentioned transfers authors one that still doesn't, so
    the application's own defaults keep applying."""
    cfg = dv.new_set_config({}, "prefix-1", "dep-1")
    lines = dv.build_env_lines({**cfg, "server_name": "localhost"})
    assert not [l for l in lines if l.startswith(("MAX_CONCURRENT_TRANSFERS",
                                                  "MAX_QUEUED_TRANSFERS",
                                                  "TRANSFER_QUEUE_WAIT_SECONDS"))]


def test_the_written_transfer_ceiling_is_what_the_application_reads():
    """The tool and the application must agree about the value, not just its spelling."""
    from app.core.config import Settings
    cfg = dv.new_set_config({"MAX_CONCURRENT_TRANSFERS": "4"}, "prefix-1", "dep-1")
    written = dv.parse_env("\n".join(
        dv.build_env_lines({**cfg, "server_name": "localhost"})))["MAX_CONCURRENT_TRANSFERS"]
    assert Settings(max_concurrent_transfers=written).max_concurrent_transfers == 4


# The cap on one multipart upload request (MAX_SINGLE_REQUEST_UPLOAD_MB): the same rules as the transfer
# ceiling above. Written only when this deployment has a value, kept across a fresh volume set, and zero
# (the cap turned off) carried as a choice rather than as unset.

def test_setup_writes_the_single_request_upload_cap_only_when_asked():
    cfg = _reusable_env_cfg()
    assert not [l for l in dv.build_env_lines(cfg) if l.startswith("MAX_SINGLE_REQUEST_UPLOAD_MB")]
    cfg["max_single_request_upload_mb"] = 128
    assert "MAX_SINGLE_REQUEST_UPLOAD_MB=128" in dv.build_env_lines(cfg)


def test_setup_accepts_the_single_request_upload_cap_flag():
    args = dv.build_parser().parse_args(
        ["setup", "--non-interactive", "--max-single-request-upload-mb", "128"])
    assert dv.parse_single_request_upload_mb(args.max_single_request_upload_mb) == 128
    unset = dv.build_parser().parse_args(["setup", "--non-interactive"])
    assert dv.parse_single_request_upload_mb(unset.max_single_request_upload_mb) is None


@pytest.mark.parametrize("raw,read", [("128", 128), ("0", 0), ("-5", 0), ("", None), (None, None)])
def test_the_single_request_upload_cap_is_read_as_the_application_reads_it(raw, read):
    assert dv.parse_single_request_upload_mb(raw) == read


def test_a_fresh_volume_set_keeps_the_single_request_upload_cap():
    cfg = dv.new_set_config({"MAX_SINGLE_REQUEST_UPLOAD_MB": "0"}, "prefix-1", "dep-1")
    assert cfg["max_single_request_upload_mb"] == 0, "the cap turned off was read as unset"
    assert "MAX_SINGLE_REQUEST_UPLOAD_MB=0" in dv.build_env_lines({**cfg, "server_name": "localhost"})
    never = dv.new_set_config({}, "prefix-1", "dep-1")
    assert not [l for l in dv.build_env_lines({**never, "server_name": "localhost"})
                if l.startswith("MAX_SINGLE_REQUEST_UPLOAD_MB")]


def test_the_single_request_upload_cap_is_documented_and_read_by_the_application():
    from app.core.config import Settings
    assert "# MAX_SINGLE_REQUEST_UPLOAD_MB=64" in (ROOT / ".env.example").read_text(encoding="utf-8")
    assert Settings.model_fields["max_single_request_upload_mb"].default == 64
    cfg = dv.new_set_config({"MAX_SINGLE_REQUEST_UPLOAD_MB": "128"}, "prefix-1", "dep-1")
    written = dv.parse_env("\n".join(
        dv.build_env_lines({**cfg, "server_name": "localhost"})))["MAX_SINGLE_REQUEST_UPLOAD_MB"]
    assert Settings(max_single_request_upload_mb=written).max_single_request_upload_mb == 128


def test_stored_bytes_parses_the_database_answer(tmp_path, monkeypatch):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: _Proc(0, stdout="\n 123456 \n"))
    assert tool._stored_bytes() == 123456


@pytest.mark.parametrize("proc", [_Proc(1, stdout=""), _Proc(0, stdout="not-a-number"), _Proc(0, stdout="")])
def test_stored_bytes_is_unknown_when_the_database_cannot_answer(tmp_path, monkeypatch, proc):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: proc)
    assert tool._stored_bytes() is None


def test_volume_capacity_reads_the_counts_the_container_prints(tmp_path, monkeypatch):
    """The 1024-blocks, Used and Available counts of `df -kP`, which the container's Python prints in that order
    (tests/test_dockvault_container_reads.py holds the read to what df printed)."""
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: _Proc(0, stdout="1048576 262144 786432\n"))
    assert tool._volume_capacity() == (262144 * 1024, 786432 * 1024, 1048576 * 1024)


@pytest.mark.parametrize("stdout", ["", "Filesystem 1024-blocks Used Available Capacity Mounted on\n", "garbage\nrow\n",
                                    "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
                                    "/dev/sda1 1048576 262144 786432 25% /app/storage\n"])
def test_volume_capacity_is_unknown_on_unusable_output(tmp_path, monkeypatch, stdout):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: _Proc(0, stdout=stdout))
    assert tool._volume_capacity() is None


@pytest.mark.parametrize("value,expected", [
    (64, "64"), (64.0, "64"), (-1, "-1"), (1.5, "1.5"), (0.5, "0.5"), (1e6, "1000000"),
])
def test_format_gb_value_never_writes_something_the_app_cannot_read(value, expected):
    """The .env value is parsed by the app's settings model at startup, so exponent notation or a
    stray '.0' is not a cosmetic matter — a deployment that cannot parse it will not start."""
    assert dv.format_gb_value(value) == expected


def test_a_fractional_ceiling_round_trips_into_the_app_settings(tmp_path, monkeypatch):
    tool = _storage_tool(tmp_path, monkeypatch, stored=0)
    tool.storage(argparse.Namespace(set_gb=1.5, non_interactive=True, no_restart=True))
    written = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["MAX_STORAGE_GB"]
    assert written == "1.5"
    # The app must accept exactly what was written (an int-typed field would refuse it and the
    # deployment would fail to start after the recreate).
    from app.core.config import Settings
    assert Settings(max_storage_gb=written).max_storage_gb == 1.5


def test_zero_is_refused_because_it_would_mean_the_opposite(tmp_path, monkeypatch):
    """MAX_STORAGE_GB=0 reads as 'no ceiling', so an operator asking for a full stop must not be
    handed unlimited storage instead — they are pointed at the live limit, whose 0 means zero."""
    tool = _storage_tool(tmp_path, monkeypatch, stored=0)
    before = (tmp_path / ".env").read_text(encoding="utf-8")
    with pytest.raises(SystemExit):
        tool.storage(argparse.Namespace(set_gb=0, non_interactive=True, no_restart=True))
    assert (tmp_path / ".env").read_text(encoding="utf-8") == before
    assert "no ceiling" in dv.storage_limit_problem(0, 0)


# --- at-rest host disk-encryption advisory + docs ----------------------------------------
def test_setup_summary_advises_host_disk_encryption(capsys):
    tool = dv.DockVault(dv.Palette(False))
    tool._print_setup_summary({"server_name": "vault.example", "web_host_port": 443,
                               "admin_username": "admin"}, healthy=True)
    out = capsys.readouterr().out
    assert "ENCRYPT THE HOST DISK" in out and "at-rest control" in out


def test_docs_document_host_fde_prerequisite_and_zk_metadata_nongoal():
    readme = (ROOT / "README.md").read_text(encoding="utf-8").lower()
    assert "full-disk encryption" in readme and "prerequisite" in readme
    zk = (ROOT / "docs" / "design" / "vault-zk-envelope-v2.md").read_text(encoding="utf-8").lower()
    assert "non-goal" in zk and "metadata" in zk


def test_update_pull_leg_persists_the_image_only_after_a_successful_pull():
    # A failed `docker compose pull` (registry outage, rate limit, unpublished/mistyped tag) must NOT
    # leave .env naming an image that cannot be pulled -- otherwise the next `restart` (down + up)
    # fails to bring the vault back. The pull runs with the new reference in the PROCESS ENVIRONMENT
    # (Compose honours it over .env) and DOCKVAULT_IMAGE is written to .env ONLY after the pull
    # succeeds. (mutation: move the _set_env_key(...DOCKVAULT_IMAGE...) call before the pull -> a
    # failed pull leaves .env pointing at the unpullable image -> this pin goes red.)
    import inspect
    src = inspect.getsource(dv.DockVault._perform_leg)
    leg = src[src.index('image = "%s:%s" % (GHCR_IMAGE, tag)'):]
    leg = leg[:leg.index("# from-source rebuilds")] if "# from-source rebuilds" in leg else leg
    # The pull passes the new reference via the process env, not by writing .env first.
    assert '_pull_env["DOCKVAULT_IMAGE"] = image' in leg
    assert "env=_pull_env" in leg
    # The .env write comes AFTER the pull-failure check, so a failed pull never persists it.
    fail_check = leg.index("pr.returncode != 0")
    persist = leg.index('_set_env_key(self._env_path(), "DOCKVAULT_IMAGE", image)')
    assert fail_check < persist, "DOCKVAULT_IMAGE must be persisted only after the pull succeeds"
    # And no .env write precedes the pull in this leg (the regression this guards against).
    pull_call = leg.index('self._run_dc("pull"')
    assert '_set_env_key(self._env_path(), "DOCKVAULT_IMAGE", image)' not in leg[:pull_call]


def test_build_env_lines_writes_the_marker_ttl_only_when_it_is_not_the_default():
    base = {
        "server_name": "localhost", "encryption_key": dv.gen_fernet_key(),
        "jwt_secret_key": dv.gen_hex(32), "vault_db_password": dv.gen_hex(16),
        "redis_password": dv.gen_hex(24), "admin_username": "admin",
        "admin_email": "a@example.com", "admin_password": "Strong-Pass-1234",
        "compose_profiles": "combined", "run_sftp": True,
    }
    # the default (300) is never written: a normal install does not mention it
    env = dv.parse_env("\n".join(dv.build_env_lines(dict(base, upload_marker_ttl_seconds=300))))
    assert "UPLOAD_MARKER_TTL_SECONDS" not in env
    # 900 was the default once. An operator who asks for it now is asking for something, and gets it.
    env2 = dv.parse_env("\n".join(dv.build_env_lines(dict(base, upload_marker_ttl_seconds=900))))
    assert env2["UPLOAD_MARKER_TTL_SECONDS"] == "900"


def test_unbuffer_stdout_makes_a_cp1252_console_able_to_print_a_matrix_note():
    # A Windows console stdout is often cp1252, which cannot encode an em dash or a curly quote; the
    # upgrade matrix's notes and vulnerability titles are printed raw (clean_matrix_text strips
    # control characters, not legitimate ones), and one such character crashed the plan printout
    # half-way through with a UnicodeEncodeError. The tool's stdout setup now reconfigures the
    # encoding too. Driven on a real text stream that starts as cp1252: before the fix it raises on
    # the write; after it, the line prints, and a character even UTF-8 cannot carry... does not exist,
    # so `replace` is held by a stream re-narrowed to ASCII afterwards.
    note = "v0.31.0 — fixes ‘stall’ handling for ≥ 2 devices"       # em dash, curly quotes, ≥
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
    with pytest.raises(UnicodeEncodeError):                           # the console as it was
        stream.write(note); stream.flush()
    raw.seek(0); raw.truncate()
    assert dv.unbuffer_stdout(stream) is True
    stream.write(note + "\n"); stream.flush()
    printed = raw.getvalue().decode("utf-8").replace("\r\n", "\n")   # the wrapper's newline is the OS's
    assert printed == note + "\n"                                     # printed whole, as UTF-8
    assert stream.line_buffering is True                              # the original purpose is kept
    # A stream that STILL cannot show a character prints a marker for it rather than dying: the
    # same setup with `replace` is what makes that so. Held on an ASCII stream re-set the same way.
    raw2 = io.BytesIO()
    narrow = io.TextIOWrapper(raw2, encoding="ascii", errors="strict")
    narrow.reconfigure(line_buffering=True, errors="replace")        # what unbuffer_stdout sets, minus the utf-8
    narrow.write(note + "\n"); narrow.flush()
    assert raw2.getvalue().replace(b"\r\n", b"\n") == b"v0.31.0 ? fixes ?stall? handling for ? 2 devices\n"


def test_setup_says_the_dot_of_a_server_name_takes_an_sftp_host_with_one_and_certifies_the_name_without():
    """The three places setup judges a host name. The server's name with a dot at its end is refused in words
    that name the dot. An SFTP host is no sign-in address and is taken with it, as SSH clients take it. A reused
    .env whose SERVER_NAME has the dot gets its certificate for the name without it, not for localhost."""
    import inspect
    source = inspect.getsource(dv)
    assert 'why = server_name_problem(server or "")' in source
    assert 'self._fail("invalid/missing server name (%s): %r" % (why, server))' in source
    assert "if sftp_public_host and not plain_host_name(sftp_public_host):" in source
    assert "not validate_server_name(sftp_public_host)" not in source
    start = source.index('server = summary.get("server_name") or "localhost"')
    block = source[start:start + 900]
    steps = ('if plain_host_name(server) and server.endswith("."):', 'server = server.rstrip(".") or "localhost"',
             "if not validate_server_name(server):", "server = \"localhost\"")
    order = [block.index(step) for step in steps]
    assert order == sorted(order), order
    # What that block does to a name: the dot goes, anything else that is no name becomes localhost.
    def certified(server):
        if dv.plain_host_name(server) and server.endswith("."):
            server = server.rstrip(".") or "localhost"
        return server if dv.validate_server_name(server) else "localhost"
    assert certified("vault.example.com.") == "vault.example.com" and certified("vault.example.com") == "vault.example.com"
    assert certified("bad name.") == "localhost" and certified(".") == "localhost" and certified("...") == "localhost"
