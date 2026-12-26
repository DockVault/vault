"""dockvault.py's side of encrypted database and cache connections, offline (docs/design/database-and-cache-encryption.md):
setup writes INTERNAL_TLS=on, every start makes tls/ and (with it on) the certificates with the image about to start
before anything is taken down, an image from before 0.40.0 takes the line out, and the certificate maker runs with no
network, no capability and the right user. Update turns it on where .env says nothing, once the new version is
healthy, and puts the line and the deployment back when the vault does not come back with it; the tls command shows,
turns on or off and renews it. Docker is never run here: its answers are given.
"""
import importlib.util
import json
import os
import re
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


@pytest.fixture(autouse=True)
def _no_selinux_unless_a_test_says_so(tmp_path_factory, monkeypatch):
    # The host's own SELinux state must not change what these tests see.
    monkeypatch.setattr(dv, "SELINUX_ENFORCE", str(tmp_path_factory.mktemp("selinux") / "enforce"))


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
        if list(argv[:3]) == ["docker", "ps", "--filter"]:
            return _Proc(0, "")                 # whether a vault runs from another folder: none does
        calls.append(list(argv))
        for prefix, proc in answers:
            if list(argv[:len(prefix)]) == list(prefix):
                return proc
        raise AssertionError("unexpected command: %s" % argv)
    return run


INFO = ("docker", "info")
PS = ("docker", "ps")
MAKER = ("docker", "run")


def test_setup_writes_it_on_and_a_remapping_engine_gets_it_off():
    assert "INTERNAL_TLS=on" in dv.build_env_lines(_cfg())
    assert "INTERNAL_TLS=on" in dv.build_env_lines(_cfg(internal_tls="on"))
    assert "INTERNAL_TLS=off" in dv.build_env_lines(_cfg(internal_tls="off"))
    env = dv.parse_env("\n".join(dv.build_env_lines(_cfg())))
    assert dv.internal_tls_on(env) and env["REDIS_PASSWORD"] == "r"


def test_setup_turns_it_off_on_an_engine_that_remaps_users_and_on_docker_desktop(tmp_path, monkeypatch, capsys):
    import argparse
    args = dv.build_parser().parse_args(["setup", "--non-interactive", "--server-name", "vault.example.com",
                                         "--admin-password", "Strong-Pass-1234"])
    # Run on Windows, every engine is Docker Desktop's (docker_desktop), so only a remapping one is told otherwise.
    windows = dv.os.name == "nt"
    other = "off" if windows else "on"
    for kind, expected in (("plain", other), ("rootless", other), ("desktop", "off"), (None, other),
                           ("remapped", "off")):
        monkeypatch.setattr(dv, "docker_engine_kind", lambda *a, _k=kind, **k: _k)
        cfg = dv.DockVault(dv.Palette(False), root=str(tmp_path))._collect_setup_config(args)
        assert cfg["internal_tls"] == expected, kind
        assert ("INTERNAL_TLS=%s" % expected) in dv.build_env_lines(cfg)
        out = capsys.readouterr().out
        assert ("userns-remap" in out) is (kind == "remapped")
        desktop = kind == "desktop" or (windows and kind != "remapped")
        assert ("Docker Desktop" in out and "tls on turns" in out) is desktop, kind
    assert isinstance(args, argparse.Namespace)


def test_windows_is_docker_desktop_whatever_the_engine_says(monkeypatch):
    assert dv.docker_desktop("desktop") is True and dv.docker_desktop("plain") is (dv.os.name == "nt")
    with monkeypatch.context() as patched:
        patched.setattr(dv.os, "name", "nt")
        said = [dv.docker_desktop(kind) for kind in ("plain", None, "desktop")]
    assert said == [True, True, True]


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


def test_a_word_the_compose_files_and_the_vault_read_differently_stops_the_start(tmp_path, monkeypatch, capsys):
    for value, known in (("on", True), ("OFF", True), ("no", True), ("", True), ("1", True), (" 1 ", False),
                         (" on", False), ("off\t", False), ("  ", False), ("y", False), ("t", False),
                         ("enabled", False)):
        assert dv.internal_tls_word_known({"INTERNAL_TLS": value}) is known, value
    assert dv.internal_tls_word_known({}) is True
    tool = _tool(tmp_path, "INTERNAL_TLS=y\nREDIS_PASSWORD=cache-password-abc\nCOMPOSE_PROFILES=combined\n")
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([], calls))
    assert tool._ensure_internal_tls() is False and calls == []
    assert "neither on nor off" in capsys.readouterr().out
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["INTERNAL_TLS"] == "y"
    # Spaces inside quotes reach the compose files as they are: " on" is off for the database and the cache.
    (tmp_path / "spaced").mkdir()
    tool = _tool(tmp_path / "spaced", 'INTERNAL_TLS=" on"\nREDIS_PASSWORD=cache-password-abc\nCOMPOSE_PROFILES=combined\n')
    assert tool._ensure_internal_tls() is False and calls == []
    assert 'INTERNAL_TLS=" on"' in capsys.readouterr().out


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


@pytest.mark.skipif(os.name == "nt", reason="POSIX owners and modes")
def test_folders_of_another_user_with_their_modes_are_not_an_error(tmp_path, monkeypatch):
    # Docker makes a missing mounted folder itself, as root, when the compose files run without this tool: this user
    # cannot change its mode then, and need not when it already has it.
    dv.prepare_tls_folders(str(tmp_path))

    def refused(*a, **k):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(dv.os, "chmod", refused)
    assert dv.prepare_tls_folders(str(tmp_path)) == str(tmp_path / "tls")
    # What another user owns is found (here: everything, as seen by a user who is not this one).
    me = os.getuid()
    assert dv.tls_owned_elsewhere(str(tmp_path / "tls")) == []
    monkeypatch.setattr(dv.os, "getuid", lambda: me + 1)
    found = dv.tls_owned_elsewhere(str(tmp_path / "tls"))
    assert str(tmp_path / "tls") in found and str(tmp_path / "tls" / "db") in found


def test_with_it_off_a_tls_folder_that_cannot_be_prepared_does_not_stop_the_start(tmp_path, monkeypatch, capsys):
    def denied(root):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(dv, "prepare_tls_folders", denied)
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([], calls))
    for text in ("REDIS_PASSWORD=\n", "INTERNAL_TLS=off\nREDIS_PASSWORD=\n"):
        tool = _tool(tmp_path, text)
        assert tool._ensure_internal_tls() is True and calls == []
        assert "nothing needs it, so the start goes on" in capsys.readouterr().out


def test_where_the_update_turns_it_on_afterwards_a_tls_folder_that_cannot_be_prepared_is_not_said(tmp_path, monkeypatch,
                                                                                               capsys):
    """The turn-on gives tls/ back to this user and says so (_tls_folder_ready): a line before it saying it could not
    be prepared would only alarm. Said again without the update's turn-on to follow. mutation: dropping the flag's
    check says it; a flag set by default stops saying it for every start."""
    def denied(root):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(dv, "prepare_tls_folders", denied)
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([], calls))
    tool = _tool(tmp_path, "REDIS_PASSWORD=\n")
    assert tool._tls_turn_on_follows is False
    tool._tls_turn_on_follows = True
    assert tool._ensure_internal_tls() is True and calls == []
    assert "Could not prepare" not in capsys.readouterr().out
    tool._tls_turn_on_follows = False
    assert tool._ensure_internal_tls() is True
    assert "Could not prepare tls/ beside .env (Operation not permitted)" in capsys.readouterr().out


def test_with_it_on_a_tls_folder_of_another_user_is_given_back_or_the_command_is_said(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-abc\nDOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.40.0\n")
    owned = [["/x/tls"]]
    monkeypatch.setattr(dv, "tls_owned_elsewhere", lambda path: owned[-1])
    repaired = []

    def repair(image, path, run=None):
        repaired.append((image, path))
        owned.append([])
        return True
    monkeypatch.setattr(dv, "repair_tls_owner", repair)
    monkeypatch.setattr(dv, "docker_engine_kind", lambda *a, **k: "plain")
    monkeypatch.setattr(dv, "run_tls_maker", lambda *a, **k: (USABLE, None))
    assert tool._ensure_internal_tls() is True
    assert repaired == [("ghcr.io/dockvault/vault:v0.40.0", str(tmp_path / "tls"))]
    assert "given back to this user" in capsys.readouterr().out
    # Not given back: the exact command, and nothing is started.
    owned[:] = [["/x/tls"]]
    monkeypatch.setattr(dv, "repair_tls_owner", lambda *a, **k: False)
    made = []
    monkeypatch.setattr(dv, "run_tls_maker", lambda *a, **k: made.append(a) or (USABLE, None))
    assert tool._ensure_internal_tls() is False and made == []
    out = capsys.readouterr().out
    assert 'sudo chown -R "$(id -u):$(id -g)" %s' % (tmp_path / "tls") in out and "Nothing was started" in out


@pytest.mark.skipif(os.name == "nt", reason="POSIX owners")
def test_the_owner_is_given_back_from_a_container_with_only_what_that_takes(tmp_path):
    seen = []
    assert dv.repair_tls_owner("img:1", str(tmp_path), run=lambda argv, **k: seen.append(argv) or _Proc(0)) is True
    (argv,) = seen
    for flag in (["--network", "none"], ["--read-only"], ["--cap-drop", "ALL"], ["--cap-add", "CHOWN"],
                 ["--security-opt", "no-new-privileges"], ["--user", "0:0"], ["--entrypoint", "python"]):
        assert any(argv[i:i + len(flag)] == flag for i in range(len(argv))), flag
    assert argv.count("--cap-add") == 2 and "%s:/tls" % tmp_path in argv and "img:1" in argv
    assert argv[-2:] == [str(os.getuid()), str(os.getgid())] and "lchown" in argv[argv.index("-c") + 1]
    assert dv.repair_tls_owner("img:1", str(tmp_path), run=lambda argv, **k: _Proc(1)) is False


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


def test_an_engine_that_cannot_be_asked_is_taken_for_a_rootful_one(tmp_path, monkeypatch):
    # As root with no capability, the maker could not write the host user's tls/ on a rootful engine.
    st = os.stat(tmp_path)
    monkeypatch.setattr(dv.os, "name", "posix")
    assert dv.tls_maker_user(None, str(tmp_path)) == "%d:%d" % (st.st_uid, st.st_gid)
    seen = []
    dv.run_tls_maker("img:1", str(tmp_path), run=lambda argv, **k: seen.append(list(argv)) or _Proc(1),
                     enforcing=False)
    assert seen[0][:2] == ["docker", "info"]
    made = seen[1]
    assert made[made.index("--user") + 1] == "%d:%d" % (st.st_uid, st.st_gid) and "--cap-add" not in made
    monkeypatch.setattr(dv.os, "name", "nt")                # Windows: Docker Desktop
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


def test_selinux_is_enforcing_only_where_its_file_reads_1(tmp_path):
    enforce = tmp_path / "enforce"
    assert dv.selinux_enforcing(str(enforce)) is False
    for text, expected in (("1\n", True), ("0\n", False), ("", False)):
        enforce.write_text(text, encoding="ascii")
        assert dv.selinux_enforcing(str(enforce)) is expected, text


def test_where_selinux_is_enforcing_the_maker_labels_tls_for_containers_and_a_failure_names_it(tmp_path, monkeypatch):
    seen = []

    def run(argv, *a, **k):
        seen.append(list(argv))
        return _Proc(1, json.dumps({"usable": False, "error": "PermissionError: Permission denied"}))
    for enforcing in (True, False):
        seen.clear()
        answer, why = dv.run_tls_maker("img:1", str(tmp_path), kind="plain", run=run, enforcing=enforcing)
        mount = seen[0][seen[0].index("-v") + 1]
        assert mount.endswith(":/tls:z") is enforcing, mount
        assert why.startswith("PermissionError: Permission denied")
        assert ("SELinux is enforcing" in why and "chcon -R -t container_file_t tls" in why) is enforcing, why
    status = dv.tls_maker_argv("img:1", str(tmp_path), action="status", relabel=True)
    assert status[status.index("-v") + 1].endswith(":/tls:ro,z")
    # Read from the host when not given; an image from before the maker is still just that.
    enforce = tmp_path / "enforce"
    enforce.write_text("1\n", encoding="ascii")
    monkeypatch.setattr(dv, "SELINUX_ENFORCE", str(enforce))
    seen.clear()
    dv.run_tls_maker("img:1", str(tmp_path), kind="plain", run=run)
    assert seen[0][seen[0].index("-v") + 1].endswith(":/tls:z")
    old = _Proc(1, "", "/usr/local/bin/python: No module named app.core.internal_tls\n")
    assert dv.run_tls_maker("img:1", str(tmp_path), kind="plain", run=lambda *a, **k: old) == (None, "older image")


@pytest.mark.skipif(not hasattr(os, "getuid"), reason="the owner is given back on POSIX hosts only")
def test_where_selinux_is_enforcing_the_owner_repair_labels_tls_too(tmp_path, monkeypatch):
    seen = []
    dv.repair_tls_owner("img:1", str(tmp_path), run=lambda argv, **k: seen.append(argv) or _Proc(0))
    enforce = tmp_path / "enforce"
    enforce.write_text("1\n", encoding="ascii")
    monkeypatch.setattr(dv, "SELINUX_ENFORCE", str(enforce))
    dv.repair_tls_owner("img:1", str(tmp_path), run=lambda argv, **k: seen.append(argv) or _Proc(0))
    mounts = [argv[argv.index("-v") + 1] for argv in seen]
    assert mounts == ["%s:/tls" % tmp_path, "%s:/tls:z" % tmp_path]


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


@pytest.mark.parametrize("label, older", [("0.39.4", True), ("v0.38.2", True), ("0.40.0", False), ("0.41.1", False),
                                          ("development", True), ("", True), ("<no value>", True)])
def test_the_image_s_version_label_decides_whether_it_is_older(tmp_path, label, older):
    # The maker's words say "older" only where the image says no version (a local or custom build): an image that says
    # it is 0.40.0 or later and has no maker is broken, not older, and must not take encryption off.
    def run(argv, *a, **k):
        if list(argv[:3]) == ["docker", "image", "inspect"]:
            return _Proc(0, label + "\n")
        return _Proc(1, "", "/usr/local/bin/python: No module named app.core.internal_tls\n")
    answer, why = dv.run_tls_maker("img:1", str(tmp_path), kind="plain", run=run)
    assert answer is None
    assert (why == "older image") is older, why
    if not older:
        assert label in why
    assert dv.image_version_label("img:1", run=lambda *a, **k: _Proc(0, label + "\n")) == (
        label if label not in ("", "<no value>") else None)


def test_off_makes_the_folders_and_runs_no_docker(tmp_path, monkeypatch):
    tool = _tool(tmp_path, "COMPOSE_PROFILES=combined\nREDIS_PASSWORD=\n")
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([], calls))
    assert tool._ensure_internal_tls() is True
    assert calls == [] and (tmp_path / "tls" / "db").is_dir() and (tmp_path / "tls" / "ca").is_dir()


def test_on_makes_the_certificates_with_the_image_about_to_start(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-abc\nDOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.40.0\n")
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
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-abc\n")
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


def test_an_image_from_before_it_takes_the_line_out_and_says_so(tmp_path, monkeypatch, capsys):
    # Not off: off would be kept by every later update, and the deployment would stay unencrypted for good. No line
    # means off for the older image, and the next update to 0.40.0 or later turns it on again.
    old = _Proc(1, "", "/usr/local/bin/python: No module named app.core.internal_tls\n")
    answers = [(INFO, _Proc(0, "Linux|\n")), (MAKER, old), (("docker", "image", "inspect"), _Proc(0, "0.39.0\n"))]
    for password, desktop in (("abc", False), ("cache-password-abc", False), ("", False), ("", True)):
        tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=%s\nDOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.39.0\n"
                     % password)
        monkeypatch.setattr(dv.subprocess, "run", _docker(answers, []))
        monkeypatch.setattr(dv, "docker_desktop", lambda kind, _d=desktop: _d)
        assert tool._ensure_internal_tls() is True
        env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
        assert "INTERNAL_TLS" not in env and env["REDIS_PASSWORD"] == password
        assert dv.internal_tls_due(env, "v0.40.0")
        out = " ".join(capsys.readouterr().out.split())
        assert "from before 0.40.0" in out
        # On Docker Desktop update does not turn it on by itself: tls on does, and that is what is said.
        assert ("turns it on again" in out) is not desktop
        assert ("on Docker Desktop update leaves it off, and python3 dockvault.py tls on turns it on" in out) is desktop


def test_a_cache_password_that_is_short_or_has_a_control_character_is_refused(tmp_path, monkeypatch, capsys):
    assert dv.redis_password_problem("a" * 16) is None and dv.redis_password_problem(dv.gen_hex(24)) is None
    assert "shorter than 16" in dv.redis_password_problem("a" * 15)
    for bad in ("a" * 16 + "\n", "tab\there-and-long-enough", "del\x7f-and-long-enough"):
        assert "control character" in dv.redis_password_problem(bad), repr(bad)
    # The start: refused, .env left as it was, and the password never said.
    for password in ("short-one", '"long-enough\tbut-tabbed"'):
        text = "INTERNAL_TLS=on\nREDIS_PASSWORD=%s\nCOMPOSE_PROFILES=combined\n" % password
        tool = _tool(tmp_path, text)
        made = []
        monkeypatch.setattr(dv, "run_tls_maker", lambda *a, **k: made.append(a) or (USABLE, None))
        monkeypatch.setattr(dv, "docker_engine_kind", lambda *a, **k: "plain")
        monkeypatch.setattr(dv, "image_version_label", lambda *a, **k: "development")    # a local build
        monkeypatch.setattr(tool, "_tls_folder_ready", lambda image: str(tmp_path / "tls"))
        assert tool._ensure_internal_tls() is False
        assert (tmp_path / ".env").read_text(encoding="utf-8") == text
        out = capsys.readouterr().out
        assert "REDIS_PASSWORD in .env" in out and "Nothing was started" in out
        assert password.strip('"') not in out
        assert made == [], "refused before the certificate maker runs: tls/ is left as it was"
    # Turning it on: refused before anything changes.
    text = "COMPOSE_PROFILES=combined\nREDIS_PASSWORD=short-one\n"
    (tmp_path / "on").mkdir()
    tool, seen = _turn_on_tool(tmp_path / "on", monkeypatch, text)
    assert tool._turn_internal_tls_on(automatic=True) is False
    assert (tmp_path / "on" / ".env").read_text(encoding="utf-8") == text
    assert seen["recreates"] == [] and seen["made"] == 0 and tool._read_switch_mark() is None
    out = capsys.readouterr().out
    assert "Not turned on: REDIS_PASSWORD in .env is shorter than 16 characters" in out and "short-one" not in out


def test_certificates_that_cannot_be_made_stop_the_start(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-abc\nCOMPOSE_PROFILES=combined\n")
    denied = _Proc(1, json.dumps({"usable": False, "error": "PermissionError: Permission denied"}))
    calls = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([(INFO, _Proc(0, "Linux|name=userns\n")),
                                                       (MAKER, denied)], calls))
    assert tool._ensure_internal_tls() is False
    out = capsys.readouterr().out
    assert "could not be made (PermissionError: Permission denied)" in out and "userns-remap" in out
    # Nothing in .env changed.
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["INTERNAL_TLS"] == "on"
    # Not even an empty cache password: the certificates come first.
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=\nCOMPOSE_PROFILES=combined\n")
    assert tool._ensure_internal_tls() is False
    assert (tmp_path / ".env").read_text(encoding="utf-8") == "INTERNAL_TLS=on\nREDIS_PASSWORD=\nCOMPOSE_PROFILES=combined\n"
    # And the stack is neither taken down nor started.
    dc = []
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: dc.append(a) or _Proc(0, "{}"))
    monkeypatch.setattr(tool, "_refuse_what_the_vault_refuses", lambda *a, **k: None)
    assert tool._recreate_stack(build=False) is False
    assert not [a for a in dc if a and a[0] in ("up", "rm", "stop", "down")]


def test_every_start_makes_the_certificates_before_up(tmp_path, monkeypatch):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-abc\nCOMPOSE_PROFILES=combined\n")
    order = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([(INFO, _Proc(0, "Linux|\n")), (PS, _Proc(0, "")),
                                                       (MAKER, _Proc(0, json.dumps(USABLE)))], order))
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: order.append(list(a)) or _Proc(0, "{}"))
    monkeypatch.setattr(tool, "_refuse_what_the_vault_refuses", lambda *a, **k: None)
    assert tool._recreate_stack(build=False) is True
    made = [i for i, c in enumerate(order) if c[:2] == ["docker", "run"]]
    up = [i for i, c in enumerate(order) if c and c[0] == "up"]
    assert made and up and made[0] < up[0]


def test_the_check_of_env_starts_the_database_without_tls(tmp_path, monkeypatch):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-abc\nCOMPOSE_PROFILES=combined\n")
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


def test_the_tool_and_the_vault_warn_from_the_same_day():
    from app.core import internal_tls
    assert dv.TLS_WARN_DAYS == internal_tls.WARN_DAYS
    import datetime
    now = datetime.datetime(2026, 12, 18, tzinfo=datetime.timezone.utc)
    in_45 = {"vault-db": now + datetime.timedelta(days=45)}
    assert len(dv.tls_date_warnings(in_45, now=now)) == 1


def _restart_tool(tmp_path, monkeypatch, maker):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-abc\nCOMPOSE_PROFILES=combined\n"
                           "DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.40.0\n")
    order = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([(INFO, _Proc(0, "Linux|\n")), (MAKER, maker)], order))
    for name, value in (("_container_logs_readable", True), ("_ensure_release_image", True), ("_cpus_fit", True)):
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


def _real_maker(tls_dir, calls):
    """A subprocess.run whose `docker run` of the certificate maker runs the real one (app/core/internal_tls.py) here,
    over ``tls_dir``, and prints what it prints."""
    import contextlib
    import io

    from app.core import internal_tls as issuer

    def run(argv, *a, **k):
        calls.append(list(argv))
        if list(argv[:2]) == list(INFO):
            return _Proc(0, "Linux|\n")
        if list(argv[:2]) == list(MAKER):
            at = list(argv).index(dv.TLS_MAKER)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = issuer.main([argv[at + 1], tls_dir] + [flag for flag in ("--force", "--drop-previous")
                                                               if flag in argv])
            return _Proc(code, out.getvalue())
        raise AssertionError("unexpected command: %s" % argv)
    return run


def test_a_renewal_that_a_failed_restart_follows_leaves_the_running_deployment_trusted(tmp_path, monkeypatch):
    # tls renew (and a start that renews the authority) writes before anything is taken down. When the start then
    # fails or is stopped, the running vault reads the new trust file at its next connection while the running
    # database and cache still present what they were started with: both must verify.
    import argparse
    import datetime

    from cryptography import x509
    from cryptography.x509 import verification
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-abc\nCOMPOSE_PROFILES=combined\n")
    tls = tmp_path / "tls"
    monkeypatch.setattr(dv.subprocess, "run", _real_maker(str(tls), []))
    assert tool._ensure_internal_tls() is True
    running = {folder: (tls / folder / "server.pem").read_bytes() for folder in ("db", "redis")}
    monkeypatch.setattr(tool, "_app_running", lambda: True)
    monkeypatch.setattr(tool, "_refuse_incomplete_restore", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_refuse_beside_another", lambda *a, **k: None)
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))

    def restart_fails():
        raise SystemExit(1)
    monkeypatch.setattr(tool, "_restart_for_tls", restart_fails)
    monkeypatch.setattr(tool, "_limits_fit", lambda: True)
    with pytest.raises(SystemExit):
        tool.tls(argparse.Namespace(tls_action="renew"))
    store = verification.Store(x509.load_pem_x509_certificates((tls / "ca" / "ca.pem").read_bytes()))
    now = datetime.datetime.now(datetime.timezone.utc)
    for folder, name in (("db", "vault-db"), ("redis", "vault-redis")):
        verifier = verification.PolicyBuilder().store(store).time(now).build_server_verifier(x509.DNSName(name))
        renewed = (tls / folder / "server.pem").read_bytes()
        assert renewed != running[folder]
        verifier.verify(x509.load_pem_x509_certificate(running[folder]), [])     # what still runs
        verifier.verify(x509.load_pem_x509_certificate(renewed), [])             # what the next start serves


def _verifies(tls, folder, pem):
    import datetime

    from cryptography import x509
    from cryptography.x509 import verification
    store = verification.Store(x509.load_pem_x509_certificates((tls / "ca" / "ca.pem").read_bytes()))
    now = datetime.datetime.now(datetime.timezone.utc)
    verifier = verification.PolicyBuilder().store(store).time(now).build_server_verifier(
        x509.DNSName({"db": "vault-db", "redis": "vault-redis"}[folder]))
    try:
        verifier.verify(x509.load_pem_x509_certificate(pem), [])
        return True
    except verification.VerificationError:
        return False


@pytest.mark.parametrize("recreated", [True, False])
def test_renew_and_a_healthy_restart_leave_only_the_new_authority_trusted(tmp_path, monkeypatch, capsys, recreated):
    # A renewal ends a key someone took only once the authority it replaced is no longer trusted: when the restart
    # that recreated every container on the new certificates is healthy. A restart that did not come up keeps it.
    import argparse
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-abc\nCOMPOSE_PROFILES=combined\n")
    tls = tmp_path / "tls"
    calls = []
    maker = _real_maker(str(tls), calls)

    def run(argv, *a, **k):
        if list(argv[:2]) == ["docker", "inspect"]:
            calls.append(list(argv))
            return _Proc(0, "healthy\n")
        if tuple(argv[:2]) == PS:
            return _Proc(0, "")
        return maker(argv, *a, **k)
    monkeypatch.setattr(dv.subprocess, "run", run)
    assert tool._ensure_internal_tls() is True
    before = {folder: (tls / folder / "server.pem").read_bytes() for folder in ("db", "redis")}
    for name, value in (("_app_running", True), ("_container_logs_readable", True),
                        ("_normalize_compose_profile", "combined"), ("_remove_inactive_profile", True)):
        monkeypatch.setattr(tool, name, lambda *a, _v=value, **k: _v)
    monkeypatch.setattr(tool, "_refuse_incomplete_restore", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_tail_logs", lambda *a, **k: None)
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: _Proc(0 if recreated else 1))
    if recreated:
        tool.tls(argparse.Namespace(tls_action="renew"))
    else:
        with pytest.raises(SystemExit):
            tool.tls(argparse.Namespace(tls_action="renew"))
    held = (tls / "ca" / "ca.pem").read_bytes().count(b"BEGIN CERTIFICATE")
    for folder in ("db", "redis"):
        assert _verifies(tls, folder, (tls / folder / "server.pem").read_bytes())
        assert _verifies(tls, folder, before[folder]) is not recreated, folder
        assert (tls / folder / "ca.pem").read_bytes() == (tls / "ca" / "ca.pem").read_bytes()
    assert held == (1 if recreated else 2)
    assert ("no longer trusted" in capsys.readouterr().out) is recreated


def test_a_release_image_is_made_present_before_its_certificate_maker_runs(tmp_path, monkeypatch):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-abc\nCOMPOSE_PROFILES=combined\n"
                           "DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.40.0\n")
    order = []
    monkeypatch.setattr(dv.subprocess, "run", _docker([
        (INFO, _Proc(0, "Linux|\n")), (MAKER, _Proc(0, json.dumps(USABLE))),
        (("docker", "image", "inspect"), _Proc(1, "")), (("docker", "pull"), _Proc(0, "")), (PS, _Proc(0, "")),
        (("docker", "compose"), _Proc(0, "{}"))], order))
    monkeypatch.setattr(tool, "_refuse_what_the_vault_refuses", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_container_logs_readable", lambda: True)
    assert tool._start_secure_stack() is True
    pulled = [i for i, c in enumerate(order) if "pull" in c]
    made = [i for i, c in enumerate(order) if c[:2] == ["docker", "run"]]
    up = [i for i, c in enumerate(order) if c[:2] == ["docker", "compose"] and "up" in c]
    assert pulled and made and up and pulled[0] < made[0] < up[0], order


def test_status_says_whether_the_connections_are_encrypted():
    import datetime
    now = datetime.datetime(2026, 12, 18, tzinfo=datetime.timezone.utc)
    soon = {"vault-db": datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc),
            "vault-redis": datetime.datetime(2027, 12, 1, tzinfo=datetime.timezone.utc)}
    lines = dv.internal_tls_status_lines({"INTERNAL_TLS": "on"}, soon, now=now)
    assert lines[0] == ("encrypted, the certificates checked (INTERNAL_TLS=on)", "green")
    assert len(lines) == 2 and "the database's certificate ends on 2027-01-01" in lines[1][0]
    assert lines[1][1] == "yellow"
    assert "no certificates yet" in dv.internal_tls_status_lines({"INTERNAL_TLS": "on"}, {}, now=now)[1][0]
    off = dv.internal_tls_status_lines({"INTERNAL_TLS": "off"}, soon, now=now)
    assert off == [("not encrypted (INTERNAL_TLS=off); python3 dockvault.py tls on turns it on", "yellow")]
    assert "has no line" in dv.internal_tls_status_lines({}, {}, now=now)[0][0]


@pytest.mark.parametrize("env, version, due", [
    ({}, "v0.40.0", True), ({}, "0.41.2", True), ({}, "v0.39.9", False), ({}, "latest", False), ({}, None, False),
    ({"INTERNAL_TLS": "off"}, "v0.40.0", False), ({"INTERNAL_TLS": "on"}, "v0.40.0", False),
    ({"INTERNAL_TLS": ""}, "v0.40.0", False),
])
def test_update_turns_it_on_only_where_env_says_nothing(env, version, due):
    assert dv.internal_tls_due(env, version) is due


PROVEN = {"internal_tls": True, "database": {"ok": True, "ssl": True, "version": "TLSv1.3"}, "cache": {"ok": True}}


def _turn_on_tool(tmp_path, monkeypatch, env_text, healthy=(True,), counted=(5, 5), started=(True,), probe=PROVEN,
                  auth=([], True), maker=(USABLE, None), engine="plain"):
    """A tool whose switch to encrypted connections runs with the given answers: the database's own rules and how it
    stores the password (auth), the certificate maker, each recreate's start, each health wait, what the vault says it
    reaches (probe), the database's count of encrypted connections, and what the Docker engine is (on every host
    alike). Each recreate records .env and the marker."""
    tool = _tool(tmp_path, env_text)
    monkeypatch.setattr(dv, "docker_engine_kind", lambda *a, _k=engine, **k: _k)
    monkeypatch.setattr(dv, "docker_desktop", lambda kind: kind == "desktop")
    seen = {"recreates": [], "marks": [], "waits": 0, "made": 0}
    started, healthy = list(started), list(healthy)

    def recreate(build):
        seen["recreates"].append(dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8")))
        seen["marks"].append(tool._read_switch_mark())
        return started.pop(0) if started else True

    def wait(profiles):
        seen["waits"] += 1
        return healthy.pop(0) if healthy else True

    def make(*a, **k):
        seen["made"] += 1
        return maker

    monkeypatch.setattr(tool, "_recreate_stack", recreate)
    monkeypatch.setattr(tool, "_wait_secure_healthy", wait)
    monkeypatch.setattr(tool, "_database_tls_count", lambda: counted)
    monkeypatch.setattr(tool, "_database_auth_report", lambda: auth)
    monkeypatch.setattr(tool, "_vault_probe", lambda profiles: probe)
    monkeypatch.setattr(tool, "_tail_logs", lambda *a, **k: None)
    monkeypatch.setattr(dv, "run_tls_maker", make)
    return tool, seen


def test_turning_it_on_writes_a_password_and_starts_with_it(tmp_path, monkeypatch, capsys):
    text = "COMPOSE_PROFILES=combined\nREDIS_PASSWORD=\nENCRYPTION_KEY=keep\n"
    tool, seen = _turn_on_tool(tmp_path, monkeypatch, text)
    assert tool._turn_internal_tls_on() == "on"
    (started,) = seen["recreates"]
    assert started["INTERNAL_TLS"] == "on" and len(started["REDIS_PASSWORD"]) == 48
    assert started["ENCRYPTION_KEY"] == "keep" and seen["made"] == 1
    out = capsys.readouterr().out
    assert "Encrypted:" in out and started["REDIS_PASSWORD"] not in out
    # The marker was there while it started, and is gone once it is proven.
    assert seen["marks"] == [{"previous": None}] and tool._read_switch_mark() is None
    # A password already there is kept.
    tool, seen = _turn_on_tool(tmp_path, monkeypatch, "REDIS_PASSWORD=my-own-cache-password\n")
    assert tool._turn_internal_tls_on() == "on" and seen["recreates"][0]["REDIS_PASSWORD"] == "my-own-cache-password"


@pytest.mark.parametrize("why", ["older", "failed"])
def test_certificates_that_cannot_be_made_change_nothing(tmp_path, monkeypatch, capsys, why):
    # The certificates come before anything in .env, and before the marker.
    text = "COMPOSE_PROFILES=combined\nREDIS_PASSWORD=\n"
    maker = (None, "older image") if why == "older" else (None, "PermissionError: Permission denied")
    tool, seen = _turn_on_tool(tmp_path, monkeypatch, text, maker=maker)
    assert tool._turn_internal_tls_on() is False
    assert (tmp_path / ".env").read_text(encoding="utf-8") == text
    assert seen["recreates"] == [] and tool._read_switch_mark() is None
    assert "Nothing was changed" in capsys.readouterr().out


@pytest.mark.parametrize("case", ["not started", "not healthy", "plain connection left", "not asked",
                                  "database not reached", "database not encrypted", "cache not reached"])
def test_a_vault_that_does_not_come_back_with_it_is_put_back(tmp_path, monkeypatch, capsys, case):
    text = "COMPOSE_PROFILES=combined\nREDIS_PASSWORD=\n# a comment kept\nENCRYPTION_KEY=keep\n"
    kwargs = {"not started": {"started": (False, True)}, "not healthy": {"healthy": (False, True)},
              "plain connection left": {"counted": (4, 5)}, "not asked": {"probe": None},
              "database not reached": {"probe": dict(PROVEN, database={"ok": False, "ssl": False})},
              "database not encrypted": {"probe": dict(PROVEN, database={"ok": True, "ssl": False})},
              "cache not reached": {"probe": dict(PROVEN, cache={"ok": False})}}[case]
    tool, seen = _turn_on_tool(tmp_path, monkeypatch, text, **kwargs)
    assert tool._turn_internal_tls_on() == "back"
    # The line is as it was (none), the password written for it stays (it works without encryption too), and the
    # deployment was started again without it.
    after = (tmp_path / ".env").read_text(encoding="utf-8")
    env = dv.parse_env(after)
    assert "INTERNAL_TLS" not in env and len(env["REDIS_PASSWORD"]) == 48 and env["ENCRYPTION_KEY"] == "keep"
    assert "# a comment kept" in after
    assert len(seen["recreates"]) == 2 and "INTERNAL_TLS" not in seen["recreates"][1]
    assert seen["recreates"][1]["REDIS_PASSWORD"] == env["REDIS_PASSWORD"]
    assert tool._read_switch_mark() is None
    out = capsys.readouterr().out
    assert "Not turned on" in out and "up again, unencrypted" in out
    # With no line, each update tries again: said, with the command that stops it.
    assert "Each update tries again" in out and "tls off stops that" in out


def test_on_docker_desktop_a_switch_put_back_promises_no_retry_from_update(tmp_path, monkeypatch, capsys):
    # Update never turns it on by itself on Docker Desktop: a failed tls on there must not say that each update tries.
    tool, seen = _turn_on_tool(tmp_path, monkeypatch, "REDIS_PASSWORD=cache-password-x16\n", healthy=(False, True),
                               engine="desktop")
    assert tool._turn_internal_tls_on() == "back"
    assert "INTERNAL_TLS" not in dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    out = capsys.readouterr().out
    assert "Each update tries again" not in out and "tls off stops that" not in out
    assert "On Docker Desktop update does not try it by itself." in out and "tls on tries again" in out


def test_an_explicit_off_is_put_back_as_off(tmp_path, monkeypatch, capsys):
    tool, seen = _turn_on_tool(tmp_path, monkeypatch, "INTERNAL_TLS=off\nREDIS_PASSWORD=cache-password-x16\n", healthy=(False, True))
    assert tool._turn_internal_tls_on() == "back"
    assert seen["marks"][0] == {"previous": "off"}
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["INTERNAL_TLS"] == "off"
    assert "Each update tries again" not in capsys.readouterr().out          # off is kept: nothing retries


def test_an_image_from_before_it_is_not_reported_as_turned_on(tmp_path, monkeypatch, capsys):
    tool, seen = _turn_on_tool(tmp_path, monkeypatch, "REDIS_PASSWORD=cache-password-x16\n")

    def recreate(build):
        tool._remove_env_keys(tool._env_path(), ["INTERNAL_TLS"])       # what _ensure_internal_tls does for it
        return True
    monkeypatch.setattr(tool, "_recreate_stack", recreate)
    assert tool._turn_internal_tls_on() == "back"
    # Not proven, so not said; whether it came up is asked once (healthy here), not assumed.
    assert "Encrypted" not in capsys.readouterr().out and seen["waits"] == 1
    assert tool._read_switch_mark() is None


@pytest.mark.parametrize("scram, said", [(False, "an older form (md5)"), (None, "stores no password")])
def test_a_password_stored_for_md5_or_none_stops_it_before_anything_changes(tmp_path, monkeypatch, capsys, scram,
                                                                              said):
    text = "COMPOSE_PROFILES=combined\nREDIS_PASSWORD=\n"
    tool, seen = _turn_on_tool(tmp_path, monkeypatch, text, auth=([], scram))
    assert tool._turn_internal_tls_on() is False
    assert (tmp_path / ".env").read_text(encoding="utf-8") == text
    assert seen["recreates"] == [] and seen["made"] == 0
    out = capsys.readouterr().out
    assert said in out and "\\password" in out
    assert ("md5" in out) is (scram is False)


def test_rules_of_the_database_s_own_are_said_and_leave_update_s_turn_on_to_the_operator(tmp_path, monkeypatch,
                                                                                             capsys):
    text = "COMPOSE_PROFILES=combined\nREDIS_PASSWORD=cache-password-x16\n"
    tool, seen = _turn_on_tool(tmp_path, monkeypatch, text, auth=(["3", "9"], True))
    assert tool._turn_internal_tls_on(automatic=True) is False
    assert (tmp_path / ".env").read_text(encoding="utf-8") == text and seen["recreates"] == []
    out = capsys.readouterr().out
    assert "lines 3, 9" in out and "tls on turns it on" in out
    # Asked for by name (tls on): said, and done.
    assert tool._turn_internal_tls_on() == "on"
    assert "lines 3, 9" in capsys.readouterr().out


def test_a_database_that_cannot_be_asked_leaves_update_s_turn_on_to_the_operator(tmp_path, monkeypatch, capsys):
    text = "COMPOSE_PROFILES=combined\nREDIS_PASSWORD=cache-password-x16\n"
    tool, seen = _turn_on_tool(tmp_path, monkeypatch, text, auth=None)
    assert tool._turn_internal_tls_on(automatic=True) is False
    assert (tmp_path / ".env").read_text(encoding="utf-8") == text
    assert seen["recreates"] == [] and seen["made"] == 0 and tool._read_switch_mark() is None
    out = capsys.readouterr().out
    assert "could not be asked" in out and "tls on turns it on" in out
    # Asked for by name (tls on): said, and done (the vault's own proof still decides).
    assert tool._turn_internal_tls_on() == "on"
    assert "without those checks" in capsys.readouterr().out


def test_the_database_s_answer_is_read_as_line_numbers_and_a_boolean(tmp_path, monkeypatch):
    tool = _tool(tmp_path, "REDIS_PASSWORD=cache-password-x16\n")
    for out, code, expected in (("3,9|t\n", 0, (["3", "9"], True)), ("|f\n", 0, ([], False)), ("|t", 0, ([], True)),
                                ("|n\n", 0, ([], None)), ("", 1, None), ("ERROR\n", 0, None), ("1|x\n", 0, None)):
        monkeypatch.setattr(dv.subprocess, "run", lambda *a, _o=out, _c=code, **k: _Proc(_c, _o))
        assert tool._database_auth_report() == expected, out
    seen = []
    monkeypatch.setattr(dv.subprocess, "run", lambda argv, **k: seen.append(argv) or _Proc(0, "|t\n"))
    tool._database_auth_report()
    (argv,) = seen
    assert argv[:4] == ["docker", "exec", dv.DB_CONTAINER, "psql"]
    sql = argv[-1]
    assert "pg_hba_file_rules" in sql and "SCRAM-SHA-256$" in sql and "rolpassword like" in sql
    # No password stored reads as none, not as md5.
    assert "when rolpassword is null then 'n'" in sql and sql.endswith("'n')")


def test_what_the_vault_says_it_reaches_is_the_proof(tmp_path, monkeypatch):
    tool = _tool(tmp_path, "REDIS_PASSWORD=cache-password-x16\n")
    monkeypatch.setattr(tool, "_database_tls_count", lambda: (5, 5))
    for probe, problem in ((PROVEN, None), (None, "could not be asked"),
                           (dict(PROVEN, internal_tls=False), "does not run with INTERNAL_TLS on"),
                           (dict(PROVEN, internal_tls=None), "does not run with INTERNAL_TLS on"),
                           (dict(PROVEN, database={"ok": False}), "does not reach the database"),
                           (dict(PROVEN, database={"ok": True, "ssl": False}), "not encrypted"),
                           (dict(PROVEN, cache={"ok": False}), "does not reach the cache")):
        monkeypatch.setattr(tool, "_vault_probe", lambda profiles, _p=probe: _p)
        said = tool._switch_unproven("combined")
        assert (said is None) if problem is None else (problem in said), (probe, said)
    monkeypatch.setattr(tool, "_vault_probe", lambda profiles: PROVEN)
    monkeypatch.setattr(tool, "_database_tls_count", lambda: (4, 5))
    assert "1 of the vault's 5 connections" in tool._switch_unproven("combined")
    # Asked inside the web container, with python (the only program the vault's containers are asked to run).
    seen = []
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: seen.append(a) or _Proc(0, "noise\n" + json.dumps(PROVEN)))
    assert dv.DockVault._vault_probe(tool, "combined") == PROVEN
    assert seen[0][:3] == ("exec", "-T", tool._web_service("combined"))
    assert seen[0][3:] == ("python", "-m", dv.TLS_MAKER, "probe")
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: _Proc(1, "Traceback"))
    assert dv.DockVault._vault_probe(tool, "combined") is None


def _start_tool(tmp_path, monkeypatch, env_text, mark, started=True, probe=PROVEN):
    tool, seen = _turn_on_tool(tmp_path, monkeypatch, env_text, probe=probe)
    if mark is not None:
        dv.prepare_tls_folders(str(tmp_path))
        dv.replace_file_durably(tool._switch_mark_path(), json.dumps(mark) + "\n")
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    for name in ("_refuse_incomplete_restore", "_refuse_a_taken_admin_port", "_refuse_older_build", "_print_status"):
        monkeypatch.setattr(tool, name, lambda *a, **k: None)
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: seen["recreates"].append("start") or started)
    return tool, seen


def test_a_start_finishes_a_switch_that_stopped_before_it_was_proven(tmp_path, monkeypatch, capsys):
    # Proven now: the marker goes, the line stays.
    tool, seen = _start_tool(tmp_path, monkeypatch, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-x16\n", {"previous": None})
    tool.start()
    assert tool._read_switch_mark() is None and seen["recreates"] == ["start"]
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["INTERNAL_TLS"] == "on"
    assert "did not finish" in capsys.readouterr().out
    # Not proven: the line goes back to what the marker says, and the deployment starts again without it.
    tool, seen = _start_tool(tmp_path, monkeypatch, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-x16\n", {"previous": None},
                             probe=dict(PROVEN, cache={"ok": False}))
    tool.start()
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert "INTERNAL_TLS" not in env and tool._read_switch_mark() is None
    assert seen["recreates"][0] == "start" and len(seen["recreates"]) == 2
    assert "INTERNAL_TLS" not in seen["recreates"][1]
    # Without a marker, a start is a start.
    tool, seen = _start_tool(tmp_path, monkeypatch, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-x16\n", None,
                             probe=dict(PROVEN, cache={"ok": False}))
    tool.start()
    assert seen["recreates"] == ["start"] and "Up and healthy" in capsys.readouterr().out


@pytest.mark.parametrize("target, env_text, written", [
    ("v0.40.0", "REDIS_PASSWORD=\nINTERNAL_TLS=off\n", True), ("0.41.0", "", True),
    ("v0.40.0", "REDIS_PASSWORD=my-own-cache-password\n", False), ("v0.40.0", "REDIS_PASSWORD_FILE=/run/secrets/r\n", False),
    ("v0.39.9", "REDIS_PASSWORD=\n", False), ("latest", "REDIS_PASSWORD=\n", False),
])
def test_update_writes_a_cache_password_wherever_there_is_none(tmp_path, target, env_text, written):
    tool = _tool(tmp_path, env_text)
    before = dv.parse_env(env_text)
    assert tool._redis_password_where_empty(target) is written
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    if written:
        assert len(env["REDIS_PASSWORD"]) == 48 and env.get("INTERNAL_TLS") == before.get("INTERNAL_TLS")
    else:
        assert env.get("REDIS_PASSWORD") == before.get("REDIS_PASSWORD")


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_tls_status_says_which_key_others_can_read(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, "INTERNAL_TLS=on\n")
    monkeypatch.setattr(dv, "container_running", lambda name: False)
    for name in dv.TLS_KEYS:
        path = tmp_path / "tls" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("KEY\n", encoding="utf-8")
        path.chmod(0o600)
    (tmp_path / "tls" / "db" / "server-key.pem").chmod(0o640)
    tool._tls_status()
    out = capsys.readouterr().out
    assert "tls/db/server-key.pem can be read by other users" in out and "chmod 600 tls/db/server-key.pem" in out
    assert "ca-key.pem can be read" not in out and "redis/server-key.pem can be read" not in out
    assert "KEY" not in out
    assert dv.tls_keys_open(str(tmp_path / "tls")) == ["tls/db/server-key.pem"]


def _args(action):
    import argparse
    return argparse.Namespace(tls_action=action)


def test_the_tls_command(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    tool = _tool(tmp_path, "INTERNAL_TLS=off\nREDIS_PASSWORD=cache-password-x16\n")
    monkeypatch.setattr(tool, "_refuse_incomplete_restore", lambda *a, **k: None)
    calls = []
    monkeypatch.setattr(tool, "_ensure_internal_tls", lambda force=False: calls.append(("ensure", force)) or True)
    monkeypatch.setattr(tool, "_turn_internal_tls_on", lambda: calls.append(("turn on",)) or "on")
    monkeypatch.setattr(tool, "_restart_for_tls", lambda: calls.append(("restart",)))
    maker = {"why": None}
    monkeypatch.setattr(dv, "run_tls_maker", lambda image, tls_dir, **k: calls.append(("maker",)) or (
        {"changed": []}, maker["why"]))
    # Not running: on makes the certificates for the next start, then writes the marker that makes that start prove
    # it (or put the line back as it was), then the line.
    monkeypatch.setattr(tool, "_app_running", lambda: False)
    monkeypatch.setattr(dv, "image_present", lambda image, run=None: True)
    dv.prepare_tls_folders(str(tmp_path))
    tool.tls(_args("on"))
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["INTERNAL_TLS"] == "on"
    assert calls == [("maker",)]
    assert tool._read_switch_mark() == {"previous": "off"}
    # Already on in .env: nothing to put back, so no marker, and no start will check it: that is said, not promised.
    tool._drop_switch_mark()
    capsys.readouterr()
    tool.tls(_args("on"))
    assert tool._read_switch_mark() is None
    out = " ".join(capsys.readouterr().out.split())
    assert "puts the line back if the vault does not come up with it." not in out and "next start covers it" not in out
    assert "INTERNAL_TLS was already on in .env, and the certificates are ready for the next start. Nothing checks it" \
           " at that start" in out and "python3 dockvault.py tls on, run once the deployment runs, checks it" in out
    # Already on, with a switch an earlier run left unfinished: the next start proves that one, and that is said.
    dv.replace_file_durably(tool._switch_mark_path(), json.dumps({"previous": None}) + "\n")
    tool.tls(_args("on"))
    out = " ".join(capsys.readouterr().out.split())
    assert "checks it from the vault's side, and puts the line back" in out and "Nothing checks it" not in out
    assert tool._read_switch_mark() == {"previous": None}
    tool._drop_switch_mark()
    # Certificates that cannot be made: nothing is written.
    (tmp_path / ".env").write_text("INTERNAL_TLS=off\nREDIS_PASSWORD=cache-password-x16\n", encoding="utf-8")
    maker["why"] = "the maker failed"
    with pytest.raises(SystemExit):
        tool.tls(_args("on"))
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["INTERNAL_TLS"] == "off"
    assert tool._read_switch_mark() is None
    # Running: on goes through the path that puts things back.
    (tmp_path / ".env").write_text("INTERNAL_TLS=off\nREDIS_PASSWORD=cache-password-x16\n", encoding="utf-8")
    monkeypatch.setattr(tool, "_app_running", lambda: True)
    calls.clear()
    tool.tls(_args("on"))
    assert calls == [("turn on",)]
    # off: written, and restarted; an unfinished switch's marker goes with it.
    (tmp_path / ".env").write_text("INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-x16\n", encoding="utf-8")
    dv.prepare_tls_folders(str(tmp_path))
    dv.replace_file_durably(tool._switch_mark_path(), json.dumps({"previous": None}) + "\n")
    calls.clear()
    tool.tls(_args("off"))
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["INTERNAL_TLS"] == "off"
    assert calls == [("restart",)] and tool._read_switch_mark() is None
    # renew with it off is refused; with it on, everything is made again, and restarted.
    with pytest.raises(SystemExit):
        tool.tls(_args("renew"))
    (tmp_path / ".env").write_text("INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-x16\n", encoding="utf-8")
    calls.clear()
    tool.tls(_args("renew"))
    assert calls == [("ensure", True), ("restart",)]
    assert dict(dv.MENU)["tls"].split(" - ")[0] == "Encryption"
    assert dv.build_parser().parse_args(["tls"]).tls_action == "status"
    assert dv.build_parser().parse_args(["tls", "renew"]).tls_action == "renew"


def _stopped_tls_on_tool(tmp_path, monkeypatch, text):
    """A deployment that is not running, for tls on: Docker there, no restore under way."""
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    tool = _tool(tmp_path, text)
    monkeypatch.setattr(tool, "_refuse_incomplete_restore", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_app_running", lambda: False)
    monkeypatch.setattr(dv, "image_present", lambda image, run=None: True)
    dv.prepare_tls_folders(str(tmp_path))
    return tool


@pytest.mark.parametrize("image, present, why, version, said", [
    ("", False, None, "0.40.0",
     "this checkout has not been built on this host yet (there is no dockvault-vault:latest): python3 dockvault.py "
     "start first (it builds this checkout), then python3 dockvault.py tls on."),
    ("", True, "older image", "0.40.0",
     "dockvault-vault:latest is from before 0.40.0 and cannot encrypt these connections. It is this checkout's last "
     "build, and the checkout is newer: python3 dockvault.py update --tag v0.40.0 --source checks out v0.40.0, builds "
     "it and starts it with update's checks (python3 dockvault.py start builds this checkout as it is, without them), "
     "then python3 dockvault.py tls on. Nothing was changed."),
    ("", True, "older image", None,
     "dockvault-vault:latest is from before 0.40.0 and cannot encrypt these connections. It is this checkout's last "
     "build, and the checkout is newer: python3 dockvault.py start first (it builds this checkout), then python3 "
     "dockvault.py tls on. Nothing was changed."),
    ("ghcr.io/dockvault/vault:v0.39.1", False, "older image", "0.40.0",
     "ghcr.io/dockvault/vault:v0.39.1 is from before 0.40.0 and cannot encrypt these connections. Nothing was changed."),
])
def test_tls_on_while_stopped_on_a_source_checkout_says_to_start_first(tmp_path, monkeypatch, capsys, image, present,
                                                                        why, version, said):
    # A deployment that builds this checkout is built again by its next start, before that start makes its
    # certificates: what is built now may be older than the checkout, or missing. Missing, the way on is a start;
    # older, building it is an upgrade, so update (with --source, and its checks) comes first, where the checkout's
    # VERSION names one. A release image is used as it is, so its refusal says nothing of a build.
    text = "INTERNAL_TLS=off\nREDIS_PASSWORD=cache-password-x16\n" + ("DOCKVAULT_IMAGE=%s\n" % image if image else "")
    if version:
        (tmp_path / "VERSION").write_text(version + "\n", encoding="utf-8")
    tool = _stopped_tls_on_tool(tmp_path, monkeypatch, text)
    before = (tmp_path / ".env").read_bytes()
    monkeypatch.setattr(dv, "image_present", lambda image, run=None: present)
    made = []
    monkeypatch.setattr(dv, "run_tls_maker", lambda image, tls_dir, **k: made.append(image) or (None, why))
    with pytest.raises(SystemExit) as raised:
        tool.tls(_args("on"))
    out = " ".join(capsys.readouterr().out.split())
    assert raised.value.code == 1 and said in out
    assert (tmp_path / ".env").read_bytes() == before and tool._read_switch_mark() is None
    assert made == ([] if not (present or image) else [image or "dockvault-vault:latest"])


def test_tls_on_while_stopped_marks_the_switch_before_it_writes_the_line(tmp_path, monkeypatch, capsys):
    # However the run ends (Ctrl-C after the certificates are made), the next start finds the marker and proves the
    # switch or puts the line back: the certificates come first, then the marker, then the line.
    text = "INTERNAL_TLS=off\nREDIS_PASSWORD=cache-password-x16\n"
    tool = _stopped_tls_on_tool(tmp_path, monkeypatch, text)
    order = []
    set_key = tool._set_env_key
    monkeypatch.setattr(tool, "_set_env_key", lambda path, key, value: order.append(
        ("line", value, tool._read_switch_mark())) or set_key(path, key, value))
    monkeypatch.setattr(dv, "run_tls_maker", lambda image, tls_dir, **k: order.append(
        ("maker", dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["INTERNAL_TLS"],
         tool._read_switch_mark())) or ({"changed": ["vault-db"]}, None))
    tool.tls(_args("on"))
    assert order == [("maker", "off", None), ("line", "on", {"previous": "off"})]
    out = capsys.readouterr().out
    assert "Made in tls/: the database's certificate." in out
    # md5 is covered by the next start's proof; rules of the database's own in pg_hba.conf are not, and that is said.
    flat = " ".join(out.split())
    assert "a password stored in the older md5 form keeps the vault from signing in, and the line is put back" in flat
    assert ("Rules of the database's own in pg_hba.conf were not checked either, and nothing at the start looks for "
            "them: while encryption is on they stop applying") in flat
    assert "tls on with the deployment running lists them" in flat and "stands for" not in flat


@pytest.mark.parametrize("case", ["file", "short", "older image", "maker failed"])
@pytest.mark.parametrize("already", [False, True])
def test_tls_on_while_stopped_refuses_what_the_running_path_refuses_and_changes_nothing(
        tmp_path, monkeypatch, capsys, case, already):
    # A cache password the cache cannot use, an image that cannot encrypt, certificates that cannot be made: refused
    # with the running path's words before anything is written, and the run ends in failure.
    password = {"file": "REDIS_PASSWORD=\nREDIS_PASSWORD_FILE=/run/secrets/redis\n",
                "short": "REDIS_PASSWORD=short\n"}.get(case, "REDIS_PASSWORD=cache-password-x16\n")
    text = "INTERNAL_TLS=%s\r\n%sDOCKVAULT_IMAGE=example/vault:0.39.1\n" % ("on" if already else "off", password)
    tool = _stopped_tls_on_tool(tmp_path, monkeypatch, text)
    (tmp_path / ".env").write_bytes(text.encode("utf-8"))
    made = []
    why = {"older image": "older image", "maker failed": "the maker failed"}.get(case)
    monkeypatch.setattr(dv, "run_tls_maker", lambda image, tls_dir, **k: made.append(image) or (
        None if why else {"changed": []}, why))
    with pytest.raises(SystemExit) as exc:
        tool.tls(_args("on"))
    assert exc.value.code == 1
    out = capsys.readouterr().out
    assert ("INTERNAL_TLS is already on in .env, but" if already else "Not turned on:") in out
    assert "Nothing was changed." in out and "Nothing was started" not in out and "tls off" not in out
    assert {"file": "REDIS_PASSWORD_FILE", "short": "REDIS_PASSWORD in .env",
            "older image": "example/vault:0.39.1 is from before 0.40.0",
            "maker failed": "the certificates could not be made (the maker failed)"}[case] in out
    assert (tmp_path / ".env").read_bytes() == text.encode("utf-8")
    assert tool._read_switch_mark() is None
    assert made == ([] if case in ("file", "short") else ["example/vault:0.39.1"])


@pytest.mark.parametrize("action", ["on", "off", "renew"])
def test_the_tls_command_does_not_guess_whether_the_deployment_runs(tmp_path, monkeypatch, capsys, action):
    # Compose could not say: whether to restart, or to prove the switch against a running vault, depends on it.
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    text = "INTERNAL_TLS=%s\nREDIS_PASSWORD=cache-password-x16\n" % ("off" if action == "on" else "on")
    tool = _tool(tmp_path, text)
    monkeypatch.setattr(tool, "_refuse_incomplete_restore", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_app_running", lambda: None)
    for name in ("_ensure_internal_tls", "_turn_internal_tls_on", "_restart_for_tls"):
        monkeypatch.setattr(tool, name, lambda *a, _n=name, **k: pytest.fail("%s ran" % _n))
    with pytest.raises(SystemExit) as raised:
        tool.tls(_args(action))
    assert raised.value.code == 1
    assert (tmp_path / ".env").read_text(encoding="utf-8") == text
    assert "could not say whether the deployment is running" in capsys.readouterr().out


def test_an_exported_line_is_read_as_compose_reads_it(tmp_path):
    # A .env also sourced by a shell: Compose reads "export KEY=value" as KEY, and so does the tool, for what it says,
    # for the refusal of two lines, and when it writes or takes the line out.
    text = "export INTERNAL_TLS=off\nREDIS_PASSWORD=cache-password-x16\nexported_name=1\n"
    assert dv.parse_env(text)["INTERNAL_TLS"] == "off" and dv.parse_env(text)["exported_name"] == "1"
    assert dv.env_key_count(text, "INTERNAL_TLS") == 1
    assert dv.env_key_count(text + "INTERNAL_TLS=on\n", "INTERNAL_TLS") == 2
    tool = _tool(tmp_path, text)
    tool._set_env_key(tool._env_path(), "INTERNAL_TLS", "on")
    after = (tmp_path / ".env").read_text(encoding="utf-8")
    assert dv.env_key_count(after, "INTERNAL_TLS") == 1 and dv.parse_env(after)["INTERNAL_TLS"] == "on"
    (tmp_path / ".env").write_text(text, encoding="utf-8")
    assert tool._remove_env_keys(tool._env_path(), ["INTERNAL_TLS"]) is True
    assert "INTERNAL_TLS" not in (tmp_path / ".env").read_text(encoding="utf-8")


def test_two_internal_tls_lines_are_refused(tmp_path, monkeypatch, capsys):
    # Compose reads the last line and this tool the first: the tool would say encrypted for a plain-text stack.
    text = "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-x16\n# INTERNAL_TLS=off\nINTERNAL_TLS_CA_FILE=/x\n INTERNAL_TLS = off\n"
    assert dv.parse_env(text)["INTERNAL_TLS"] == "on" and dv.env_key_count(text, "INTERNAL_TLS") == 2
    assert dv.env_key_count("INTERNAL_TLS_CA_FILE=/x\nINTERNAL_TLS=on\n", "INTERNAL_TLS") == 1
    tool = _tool(tmp_path, text)
    monkeypatch.setattr(dv.subprocess, "run", lambda *a, **k: pytest.fail("no Docker command may run"))
    assert tool._ensure_internal_tls() is False
    assert "INTERNAL_TLS is in .env 2 times" in capsys.readouterr().out
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    for action in ("status", "on", "off", "renew"):
        with pytest.raises(SystemExit):
            tool.tls(_args(action))
        assert "2 times" in capsys.readouterr().out
    assert (tmp_path / ".env").read_text(encoding="utf-8") == text
    ((said, colour),) = dv.internal_tls_status_lines(dv.parse_env(text), {}, lines=2)
    assert colour == "red" and "2 times" in said


def _on_tool(tmp_path, monkeypatch, probes, **kwargs):
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    tool, seen = _turn_on_tool(tmp_path, monkeypatch, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-x16\nCOMPOSE_PROFILES=combined\n",
                               **kwargs)
    probes = list(probes)
    monkeypatch.setattr(tool, "_vault_probe", lambda profiles: probes.pop(0))
    monkeypatch.setattr(tool, "_app_running", lambda: True)
    monkeypatch.setattr(tool, "_refuse_incomplete_restore", lambda *a, **k: None)
    return tool, seen


def test_tls_on_asks_the_running_vault_when_env_already_says_on(tmp_path, monkeypatch, capsys):
    # A stack started before the line was written (or with INTERNAL_TLS from the shell) runs unencrypted while .env
    # says on: tls on asks the vault, and turns it on when the vault does not run with it.
    tool, seen = _on_tool(tmp_path, monkeypatch, [dict(PROVEN, internal_tls=False), PROVEN])
    tool.tls(_args("on"))
    out = capsys.readouterr().out
    assert "Already on" not in out and "does not run with INTERNAL_TLS on" in out and "Encrypted:" in out
    assert len(seen["recreates"]) == 1 and seen["marks"] == [{"previous": "off"}]
    # Proven: said, and nothing is started again.
    tool, seen = _on_tool(tmp_path, monkeypatch, [PROVEN])
    tool.tls(_args("on"))
    assert "Already on" in capsys.readouterr().out and seen["recreates"] == []
    # Not proven, and the switch fails: put back as the deployment ran, unencrypted.
    tool, seen = _on_tool(tmp_path, monkeypatch, [dict(PROVEN, internal_tls=False)], healthy=(False, True))
    with pytest.raises(SystemExit):
        tool.tls(_args("on"))
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["INTERNAL_TLS"] == "off"
    assert [r.get("INTERNAL_TLS") for r in seen["recreates"]] == ["on", "off"]
    assert "(INTERNAL_TLS=off;" in capsys.readouterr().out


@pytest.mark.parametrize("probe", [None, dict(PROVEN, cache={"ok": False}), dict(PROVEN, database={"ok": False,
                                                                                                  "ssl": False})])
def test_tls_on_changes_nothing_when_the_running_vault_says_nothing_of_encryption(tmp_path, monkeypatch, capsys,
                                                                                   probe):
    # Could not be asked (restarting, an exec that timed out), or could not reach the database or the cache: that is
    # not an answer that it runs unencrypted, and a switch that then failed would write INTERNAL_TLS=off.
    tool, seen = _on_tool(tmp_path, monkeypatch, [probe])
    before = (tmp_path / ".env").read_text(encoding="utf-8")
    with pytest.raises(SystemExit) as raised:
        tool.tls(_args("on"))
    assert raised.value.code == 1
    assert seen["recreates"] == [] and seen["marks"] == [] and tool._read_switch_mark() is None
    assert (tmp_path / ".env").read_text(encoding="utf-8") == before
    assert "Nothing was changed" in capsys.readouterr().out


def test_update_writes_the_cache_password_before_its_stages_and_finishes_after_them():
    import ast
    import inspect
    source = inspect.getsource(dv.DockVault.update)
    tree = ast.parse("class _X:\n" + "\n".join("    " + line for line in source.splitlines()))
    text = ast.unparse(tree)
    password = text.index("self._redis_password_where_empty(legs[-1])")
    legs = text.index("self._perform_leg(")
    assert password < legs < text.index("self._finish_update(tag)")


def _finish_update_tool(tmp_path, monkeypatch, env_text, healthy=True, outcome="on", engine="plain"):
    tool = _tool(tmp_path, env_text)
    seen = []
    monkeypatch.setattr(dv, "docker_engine_kind", lambda *a, _k=engine, **k: _k)
    monkeypatch.setattr(dv, "docker_desktop", lambda kind: kind == "desktop")
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda profiles: seen.append("healthy?") or healthy)
    monkeypatch.setattr(tool, "_turn_internal_tls_on",
                        lambda automatic=False, unproven=False: seen.append(("turn on", automatic)) or outcome)
    monkeypatch.setattr(tool, "_print_sign_in_lines", lambda env: seen.append("sign in"))
    monkeypatch.setattr(tool, "_tail_logs", lambda service=None, lines=40: False)
    return tool, seen


def test_an_update_from_source_that_is_not_healthy_says_the_checkout_s_build_runs(tmp_path, monkeypatch, capsys):
    tool, seen = _finish_update_tool(tmp_path, monkeypatch, "REDIS_PASSWORD=cache-password-x16\n", healthy=False)
    with pytest.raises(SystemExit) as raised:
        tool._finish_update("v0.40.0")
    out = " ".join(capsys.readouterr().out.split())
    assert raised.value.code == 1 and "sign in" not in seen
    assert ("The deployment now runs this checkout's build of v0.40.0. python3 dockvault.py status says more; once it "
            "is fixed, python3 dockvault.py update --tag v0.40.0 --source, run again, finishes what is left.") in out


@pytest.mark.parametrize("outcome", ["on", "back", False])
def test_update_turns_it_on_once_the_new_version_is_healthy_and_then_says_where_to_sign_in(tmp_path, monkeypatch,
                                                                                         outcome):
    tool, seen = _finish_update_tool(tmp_path, monkeypatch, "REDIS_PASSWORD=cache-password-x16\n", outcome=outcome)
    tool._finish_update("v0.40.0")
    assert seen == ["healthy?", ("turn on", True), "sign in"]


def test_a_turn_on_that_leaves_the_deployment_down_ends_update_in_failure(tmp_path, monkeypatch):
    tool, seen = _finish_update_tool(tmp_path, monkeypatch, "REDIS_PASSWORD=cache-password-x16\n", outcome="down")
    with pytest.raises(SystemExit) as raised:
        tool._finish_update("v0.40.0")
    assert raised.value.code == 1
    assert seen == ["healthy?", ("turn on", True)], "no sign-in address for a deployment that is down"


@pytest.mark.parametrize("outcome", ["on", "back", "down"])
def test_update_finishes_or_undoes_a_switch_an_earlier_run_left(tmp_path, monkeypatch, outcome):
    tool, seen = _finish_update_tool(tmp_path, monkeypatch, "INTERNAL_TLS=on\nREDIS_PASSWORD=cache-password-x16\n")
    dv.prepare_tls_folders(str(tmp_path))
    dv.replace_file_durably(tool._switch_mark_path(), json.dumps({"previous": None}) + "\n")
    monkeypatch.setattr(tool, "_finish_switch", lambda started, profiles: seen.append(("finish", started)) or outcome)
    if outcome == "down":
        with pytest.raises(SystemExit) as raised:
            tool._finish_update("v0.40.0")
        assert raised.value.code == 1 and seen == [("finish", True)]
        return
    tool._finish_update("v0.40.0")
    # Decided either way: no second turn-on in the same update.
    assert seen == [("finish", True), "sign in"]


@pytest.mark.parametrize("healthy", [True, False])
def test_a_switch_whose_line_is_gone_is_checked_for_health_before_update_or_start_says_healthy(
        tmp_path, monkeypatch, capsys, healthy):
    # A marker without the line (an older image took it out, or an operator did): nothing to put back, and whether the
    # vault came up is asked of the real _finish_switch, never assumed.
    text = "REDIS_PASSWORD=cache-password-x16\n"
    tool, seen = _finish_update_tool(tmp_path, monkeypatch, text, healthy=healthy)
    monkeypatch.setattr(tool, "_tail_logs", lambda *a, **k: None)
    dv.prepare_tls_folders(str(tmp_path))
    dv.replace_file_durably(tool._switch_mark_path(), json.dumps({"previous": None}) + "\n")
    if healthy:
        tool._finish_update("v0.40.0")
        assert seen == ["healthy?", "sign in"]
    else:
        with pytest.raises(SystemExit) as raised:
            tool._finish_update("v0.40.0")
        assert raised.value.code == 1 and "sign in" not in seen and "healthy?" in seen
        assert "did NOT report healthy" in capsys.readouterr().out
    assert tool._read_switch_mark() is None and (tmp_path / ".env").read_text(encoding="utf-8") == text
    # start, the same: a deployment that does not come up ends in failure.
    tool, seen = _start_tool(tmp_path, monkeypatch, text, {"previous": None}, started=True)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda profiles: healthy)
    monkeypatch.setattr(tool, "_tail_logs", lambda *a, **k: None)
    if healthy:
        tool.start()
    else:
        with pytest.raises(SystemExit) as raised:
            tool.start()
        assert raised.value.code == 1
    assert tool._read_switch_mark() is None


@pytest.mark.parametrize("env_text, tag, healthy, said, engine", [
    ("INTERNAL_TLS=off\nREDIS_PASSWORD=cache-password-x16\n", "v0.40.0", True, True, "plain"),   # an explicit off: kept, and said
    ("REDIS_PASSWORD=cache-password-x16\n", "v0.39.1", True, False, "plain"),                     # a release without it
    ("REDIS_PASSWORD=cache-password-x16\n", "v0.40.0", False, False, "plain"),                    # not healthy: nothing is turned on
    ("REDIS_PASSWORD=cache-password-x16\n", "v0.40.0", True, True, "desktop"),                    # Docker Desktop: not proven there
])
def test_update_does_not_turn_it_on_where_it_must_not(tmp_path, monkeypatch, capsys, env_text, tag, healthy, said,
                                                      engine):
    tool, seen = _finish_update_tool(tmp_path, monkeypatch, env_text, healthy=healthy, engine=engine)
    if healthy:
        tool._finish_update(tag)
    else:
        # A new version that is not healthy ends the update in failure (exit status 1), so a script stops there.
        with pytest.raises(SystemExit) as raised:
            tool._finish_update(tag)
        assert raised.value.code == 1
    assert ("turn on", True) not in seen and ("sign in" in seen) is healthy
    out = capsys.readouterr().out
    assert ("tls on turns them on" in out) is said
    assert ("Docker Desktop" in out) is (engine == "desktop")
    if engine == "desktop":
        assert "INTERNAL_TLS" not in dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8")), "left with no line"


@pytest.mark.parametrize("env_text, engine, expected, asked", [
    ("", "desktop", "off", True),                       # no line, Docker Desktop: off, as setup, and said
    ("", "remapped", "off", True),                      # no line, an engine that remaps users: off, as setup, and said
    ("", "plain", "on", True),                          # no line elsewhere: on
    ("", "rootless", "on", True),
    ("INTERNAL_TLS=on\n", "desktop", "on", False),      # the source's own word is kept; the engine is not asked
    ("INTERNAL_TLS=off\n", "plain", "off", False),
    ("INTERNAL_TLS=\n", "plain", "off", False),         # an empty line is the source's own off, as update reads it
])
def test_a_new_volume_set_leaves_it_off_on_docker_desktop_as_setup_does(tmp_path, monkeypatch, capsys, env_text,
                                                                       engine, expected, asked):
    tool = _tool(tmp_path, env_text)
    seen = []
    monkeypatch.setattr(dv, "docker_engine_kind", lambda *a, **k: seen.append("asked") or engine)
    monkeypatch.setattr(dv, "docker_desktop", lambda kind: kind == "desktop")
    cfg = tool._new_set_config(dv.parse_env(env_text), "dockvault-x1", "x1")
    assert cfg["internal_tls"] == expected and (seen == ["asked"]) is asked
    out = capsys.readouterr().out
    assert ("Docker Desktop" in out) is (expected == "off" and asked and engine == "desktop")
    assert (dv.REMAPPED_TLS_OFF in out) is (engine == "remapped" and asked)
    assert dv.internal_tls_due(dv.parse_env(env_text), "v0.40.0") is (env_text == "")
    assert dv.new_set_config({}, "dockvault-x1", "x1")["internal_tls"] == "on"
    assert dv.new_set_config({}, "dockvault-x1", "x1", engine_off=True)["internal_tls"] == "off"
    # Both places that make a new set go through the helper that asks.
    import re
    source = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    assert len(re.findall(r"self\._new_set_config\(", source)) == 2
    assert re.findall(r"[^\w]new_set_config\(", source) == [" new_set_config(", " new_set_config("], "def and helper only"


def _flat_section(path, heading):
    text = (ROOT / path).read_text(encoding="utf-8")
    section = text[text.index(heading):]
    level = heading.split(" ")[0]
    end = section.find("\n%s " % level, len(heading))
    return " ".join(section[:end if end > 0 else None].split())


def test_the_upgrade_notes_say_to_update_the_checkout_first():
    # The dockvault.py of an older release moves the deployment to 0.40.0 without turning anything on.
    import re
    for path, heading in (("README.md", "### Upgrading to 0.40.0"),
                          ("docs/design/database-and-cache-encryption.md", "## Existing deployments")):
        said = _flat_section(path, heading)
        assert "update the checkout first (`git pull`, or `git checkout v0.40.0`)" in said, path
        assert re.search(r"older release moves the deployment to (the new version|0\.40\.0)[^.]*dockvault\.py tls on`,"
                         r" run afterwards with the new tool", said), path
        # Going back below 0.40.0, then forward again: the update that turns it on again is the new tool's.
        assert re.search(r"turns it on again[^.]*checkout (is|of) 0\.40\.0 or later[^.]*dockvault\.py tls on` "
                         r"afterwards", said), path


def test_the_design_note_says_who_mounts_tls_and_what_windows_leaves_to_the_operator():
    design = "docs/design/database-and-cache-encryption.md"
    table = [line for line in (ROOT / design).read_text(encoding="utf-8").splitlines()
             if line.startswith("| `tls/ca-key.pem`")]
    assert len(table) == 1 and "give `tls/` back to the host user" in table[0]
    certificates = _flat_section(design, "## Certificates")
    # The image names no user: on Docker Desktop the maker runs as root.
    assert "on Docker Desktop, whose file sharing maps owners itself, as root" in certificates
    assert "as the image's user" not in certificates
    assert "a second one-shot container of the same image gives `tls/` back to the host user" in certificates
    assert "Windows permissions (its access control list), which the tool does not set" in _flat_section(
        design, "## What it does not cover")


def test_the_design_note_says_where_it_is_not_proven_and_what_its_limits_are():
    design = "docs/design/database-and-cache-encryption.md"
    certificates = _flat_section(design, "## Certificates")
    # Engines that report themselves as a plain Linux engine get it on, unproven.
    assert "Colima, OrbStack and Rancher Desktop report themselves as a plain Linux engine" in certificates
    # What covers them is the switch's proof, which update and tls on run, not a fresh setup; Windows is Desktop.
    assert ("cover them for update and `tls on` only: a fresh setup writes `on` with no marker, so a first start that "
            "fails is not put back") in certificates
    assert "On Windows every engine counts as Docker Desktop, Rancher Desktop included." in certificates
    assert "what covers them is the switch's proof" not in certificates
    # Docker Desktop: setup, update and a new volume set leave it off.
    assert ("setup there writes `INTERNAL_TLS=off`, update leaves a `.env` with no `INTERNAL_TLS` line as it is, and "
            "a new volume set made from such a `.env` gets off") in certificates
    # The three-authority cap.
    assert "three renewals in a row, each followed by a start that failed, push the oldest out" in certificates
    # An exported line.
    assert "A line that begins with `export ` (a `.env` also sourced by a shell) is read as Compose reads it" in (
        _flat_section(design, "## Existing deployments"))
    assert "(not on Docker Desktop, where they are not proven yet: update leaves them off there and says so)" in (
        _flat_section("README.md", "### Upgrading to 0.40.0"))
    # The security policy says the same of setup and update.
    policy = " ".join((ROOT / ".github" / "SECURITY.md").read_text(encoding="utf-8").split())
    assert ("turns on from 0.40.0; neither does on Docker Desktop for now, nor setup on an engine that remaps users)"
            in policy)
    # A new volume set follows setup where the source .env has no line, and keeps an empty one as off.
    assert ("with no line it follows setup: on, except on Docker Desktop and on an engine that remaps users, where it "
            "is off and that is said") in _flat_section(design, "## Defaults")
    # Update does not turn it on by itself on Docker Desktop, so nothing says it retries there.
    assert "turns it on with `python3 dockvault.py update` (not on Docker Desktop) or" in _flat_section(
        design, "# Encrypted connections")
    assert "every later update tries again (not on Docker Desktop, where update never turns it on by itself;" in (
        _flat_section(design, "## Existing deployments"))
    assert "the next update to 0.40.0 or later turns it on again (not on Docker Desktop), run with a checkout" in (
        _flat_section(design, "## Existing deployments"))
    assert "the next update to 0.40.0 or later turns it on again (not on Docker Desktop), once the checkout" in (
        _flat_section("README.md", "### Upgrading to 0.40.0"))
    # Stopped tls on: md5 is covered by the next start's proof, rules of the database's own in pg_hba.conf are not.
    existing = _flat_section(design, "## Existing deployments")
    assert "A password stored as md5 is still covered: the vault cannot sign in with it" in existing
    assert ("Rules of the database's own in `pg_hba.conf` are not: nothing at the start looks for them, and while "
            "encryption is on they stop applying") in existing
    assert "stands for them" not in existing
    # The stopped path's step numbers are those of the numbered list: checks 1, certificates 2, marker 3.
    assert "certificates that cannot be made: step 2)" in existing and "The checks of step 1 need a" in existing
    assert "(step 3)" not in existing and "checks (step 2)" not in existing
    assert ("When `.env` already says on and no marker is left from an earlier switch, there is nothing for a start to "
            "prove or put back") in existing
    # Stopped too, a cache password is written where .env has none: the cache does not start without one.
    assert ("then it writes a random `REDIS_PASSWORD` where `.env` has none (the cache does not start without one), "
            "then the marker, then the line") in existing
    assert "makes the certificates (and the password, where there is none)" in existing
    # On a checkout that builds its own image, a missing build is refused with start as the way on, and an older one
    # with update's checked path first.
    assert "a missing build is refused with the way on: start first, then `tls on`;" in existing
    assert ("the refusal names `update --tag v<the checkout's version> --source`, which does it with update's checks, "
            "before `start`, which does it without them") in existing
    limits = _flat_section(design, "## What it does not cover")
    assert "so on NFS the engine refuses it (and `chcon` fails too)" in limits
    assert "with `DOCKER_HOST` naming another host's engine, that is not the engine's host" in limits


@pytest.mark.parametrize("already", [False, True])
def test_tls_on_while_stopped_writes_a_cache_password_where_env_has_none(tmp_path, monkeypatch, capsys, already):
    # .env.example ships REDIS_PASSWORD= empty, and the cache refuses to start with encryption on and no password,
    # saying that tls on writes one: so it does, with .env off and with .env already on.
    text = "INTERNAL_TLS=%s\nREDIS_PASSWORD=\n" % ("on" if already else "off")
    tool = _stopped_tls_on_tool(tmp_path, monkeypatch, text)
    monkeypatch.setattr(dv, "run_tls_maker", lambda image, tls_dir, **k: ({"changed": ["vault-db"]}, None))
    tool.tls(_args("on"))
    env = dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))
    assert re.fullmatch(r"[0-9a-f]{48}", env["REDIS_PASSWORD"]), "no random password written"
    assert env["INTERNAL_TLS"] == "on"
    out = capsys.readouterr().out
    assert ".env now holds a random REDIS_PASSWORD" in out
    # Named, never shown.
    assert env["REDIS_PASSWORD"] not in out


@pytest.mark.parametrize("case", ["older image", "maker failed", "source missing", "source older"])
@pytest.mark.parametrize("already", [False, True])
def test_tls_on_while_stopped_writes_no_cache_password_when_it_refuses(tmp_path, monkeypatch, capsys, case, already):
    # The password is written only once nothing refused: an empty REDIS_PASSWORD (as .env.example ships it) stays
    # empty, and .env byte for byte as it was, when the image, the certificates or the build refuse the switch.
    image = {"older image": "ghcr.io/dockvault/vault:v0.39.1", "maker failed": "ghcr.io/dockvault/vault:v0.40.0"}.get(case)
    text = "INTERNAL_TLS=%s\nREDIS_PASSWORD=\n%s" % ("on" if already else "off",
                                                     "DOCKVAULT_IMAGE=%s\n" % image if image else "")
    (tmp_path / "VERSION").write_text("0.40.0\n", encoding="utf-8")
    tool = _stopped_tls_on_tool(tmp_path, monkeypatch, text)
    before = (tmp_path / ".env").read_bytes()
    monkeypatch.setattr(dv, "image_present", lambda image, run=None: case != "source missing")
    why = "the maker failed" if case == "maker failed" else "older image"
    monkeypatch.setattr(dv, "run_tls_maker", lambda image, tls_dir, **k: (None, why))
    with pytest.raises(SystemExit) as raised:
        tool.tls(_args("on"))
    assert raised.value.code == 1 and "Nothing was changed." in capsys.readouterr().out
    assert (tmp_path / ".env").read_bytes() == before
    assert tool._read_switch_mark() is None


def test_tls_on_while_stopped_keeps_a_cache_password_env_has(tmp_path, monkeypatch):
    text = "INTERNAL_TLS=off\nREDIS_PASSWORD=cache-password-x16\n"
    tool = _stopped_tls_on_tool(tmp_path, monkeypatch, text)
    monkeypatch.setattr(dv, "run_tls_maker", lambda image, tls_dir, **k: ({"changed": []}, None))
    tool.tls(_args("on"))
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["REDIS_PASSWORD"] == "cache-password-x16"
