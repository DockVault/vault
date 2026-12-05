"""The settings `dockvault.py update` adds to .env from .env.example (missing_example_lines, add_missing_example_lines,
DockVault._add_example_keys).

An update left .env without the settings a newer release names: upgrading onto 0.36.1, a .env with no WEB_BIND made
Docker Compose warn that the variable is not set (harmless, as an empty value is the default, but it reads like an
error). Now, before it starts the new version, update adds at the end of .env each key .env.example names and .env
lacks, under a dated comment: empty where .env.example sets it empty, commented out otherwise, never a secret or an id
setup generates. Every line already in .env stays as it was, byte for byte, the new lines end as .env's lines do, and a
second update adds nothing. Offline: the update runs for real with its compose, health and backup calls stubbed.
"""
import argparse
import re
import subprocess
from pathlib import Path

import pytest

from test_dockvault_update import _deployment, dv

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
DAY = "2026-12-05"
# The dated comment above the lines added: it says which update added them, and when.
HEADER = ("# Added by dockvault.py update on 2026-12-05 from .env.example, which says what each does. An empty value "
          "means the same as no line; a commented-out line changes nothing.")

EXAMPLE = (
    "# Deployment mode\n"
    "COMPOSE_PROFILES=combined\n"
    "# The host address the web port is published on. Empty (the default) = every interface.\n"
    "WEB_BIND=\n"
    "WEB_HOST_PORT=443\n"
    "# SERVER_NAME=vault.example.com\n"
    "# PLAN_MAX_USERS=-1                 # cap on people\n"
    "#             RUN_SFTP=1, the SFTP server (run_combined.py). Simplest - one container,\n"
    "# BRAND_APP_NAME=My Vault\n"
)


# --- which lines ------------------------------------------------------------------------------------------------------

def test_a_key_the_example_sets_empty_is_added_empty_and_every_other_one_commented_out():
    assert dv.missing_example_lines(EXAMPLE, "COMPOSE_PROFILES=combined\n") == [
        ("WEB_BIND", "WEB_BIND="),
        ("WEB_HOST_PORT", "# WEB_HOST_PORT=443"),
        ("SERVER_NAME", "# SERVER_NAME=vault.example.com"),
        ("PLAN_MAX_USERS", "# PLAN_MAX_USERS=-1"),          # without the comment after it
        ("BRAND_APP_NAME", "# BRAND_APP_NAME=My Vault"),
    ]                                                       # a sentence that quotes RUN_SFTP=1 adds nothing


def test_the_line_that_sets_a_key_is_taken_over_one_that_shows_it():
    example = ("# SFTP_HOST_PORT=2322\n"
               "SFTP_HOST_PORT=2322\n"
               "# ALLOWED_HOSTS=vault.example.com\n"
               "ALLOWED_HOSTS=\n"
               "# API_USE_HTTPS=true terminates TLS in-process (uvicorn).\n"
               "API_USE_HTTPS=false\n"
               "# LOG_LEVEL=DEBUG\n"
               "# LOG_LEVEL=INFO\n")
    assert dv.missing_example_lines(example, "") == [
        ("SFTP_HOST_PORT", "# SFTP_HOST_PORT=2322"),
        ("ALLOWED_HOSTS", "ALLOWED_HOSTS="),
        ("API_USE_HTTPS", "# API_USE_HTTPS=false"),
        ("LOG_LEVEL", "# LOG_LEVEL=DEBUG"),
    ]


@pytest.mark.parametrize("line", ["WEB_BIND=127.0.0.1", "# WEB_BIND=127.0.0.1", "#WEB_BIND=", "export WEB_BIND=",
                                  "  WEB_BIND = 127.0.0.1", "web_bind=127.0.0.1", "\ufeffWEB_BIND=127.0.0.1"])
def test_a_key_env_names_in_any_way_is_not_added_again(line):
    keys = [key for key, _line in dv.missing_example_lines(EXAMPLE, line + "\n")]
    assert "WEB_BIND" not in keys and "WEB_HOST_PORT" in keys, keys


SECRETS_EXAMPLE = (
    "ENCRYPTION_KEY=your_fernet_key_here\n"
    "JWT_SECRET_KEY=your_jwt_secret_key_here\n"
    "VAULT_DB_PASSWORD=your_db_password_here\n"
    "ADMIN_PASSWORD=REPLACE_ME\n"
    "DATABASE_URL=postgresql://sftp_user:your_db_password_here@localhost:5432/sftp_db\n"
    "REDIS_PASSWORD=\n"
    "DEPLOYMENT_ID=\n"
    "VAULT_VOLUME_PREFIX=\n"
    "# ENCRYPTION_KEY_FILE=/run/secrets/encryption_key (and leave ENCRYPTION_KEY unset) AND actually mount\n"
    "# AUDIT_FINGERPRINT_KEY=\n"
    "# AUDIT_CHAIN_KEY=\n"
    "# LOG_TOKEN_PEPPER=                 # HMAC pepper for log-pull token hashes\n"
    "# INVITE_TOKEN_PEPPER=              # HMAC pepper for invitation token hashes\n"
    # Named as a secret is, though no release has it yet: never copied either.
    "SMTP_PASSWORD=changeme\n"
    "OIDC_CLIENT_SECRET=s3cret\n"
    "# SOME_API_TOKEN=t0ken\n"
    "LOG_LEVEL=INFO\n"
)


def test_secrets_and_the_ids_setup_generates_are_never_copied():
    assert dv.missing_example_lines(SECRETS_EXAMPLE, "") == [("LOG_LEVEL", "# LOG_LEVEL=INFO")]
    after, added = dv.add_missing_example_lines(b"COMPOSE_PROFILES=combined\n", SECRETS_EXAMPLE, DAY)
    assert [key for key, _line in added] == ["LOG_LEVEL"]
    for value in (b"your_", b"REPLACE_ME", b"changeme", b"s3cret", b"t0ken", b"ENCRYPTION_KEY", b"PEPPER",
                  b"PASSWORD", b"DEPLOYMENT_ID", b"VAULT_VOLUME_PREFIX"):
        assert value not in after, value


def test_every_value_setup_generates_is_one_update_never_copies():
    """Read from setup's own code: each value it makes with gen_hex, gen_fernet_key or gen_deployment_id, as a field of
    the configuration .env is written from or as a key it sets in .env, is a key update never takes from the example."""
    source = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    generated = {name.upper() for name in re.findall(
        r'"([a-z_]+)":\s*(?:[^,\n]*\bor\s+)?gen_(?:hex|fernet_key|deployment_id)\(', source)}
    generated |= set(re.findall(r'"([A-Z][A-Z0-9_]*)",\s*(?:"[^"\n]*"\s*%\s*)?gen_(?:hex|fernet_key|deployment_id)\(',
                                source))
    assert {"ENCRYPTION_KEY", "JWT_SECRET_KEY", "VAULT_DB_PASSWORD", "REDIS_PASSWORD", "ADMIN_PASSWORD",
            "DEPLOYMENT_ID", "LOG_TOKEN_PEPPER", "INVITE_TOKEN_PEPPER", "AUDIT_FINGERPRINT_KEY",
            "AUDIT_CHAIN_KEY"} <= generated, generated
    assert [key for key in sorted(generated) if not dv.never_copied_from_example(key)] == []


def test_every_secret_the_entrypoint_reads_from_a_file_is_one_update_never_copies():
    source = (ROOT / "docker-entrypoint.py").read_text(encoding="utf-8")
    names = re.findall(r'"([A-Z][A-Z0-9_]*)"', re.search(r"_FILE_SECRETS = \(([^)]*)\)", source).group(1))
    assert "ENCRYPTION_KEY" in names and "REDIS_PASSWORD" in names, names
    assert [name for name in names if not dv.never_copied_from_example(name)] == []
    assert [name for name in names if not dv.never_copied_from_example(name + "_FILE")] == []


def test_the_shipped_example_gives_no_secret_and_sets_nothing_but_empty_values():
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    lines = dv.missing_example_lines(example, "")
    keys = [key for key, _line in lines]
    assert ("WEB_BIND", "WEB_BIND=") in lines                 # the key whose absence Compose warned about
    assert len(keys) == len(set(keys)), keys
    assert [key for key in keys if dv.never_copied_from_example(key)] == []
    for key, line in lines:
        assert line == key + "=" or line.startswith("# %s=" % key), line
    for placeholder in ("your_fernet_key_here", "your_jwt_secret_key_here", "your_db_password_here", "REPLACE_ME"):
        assert not any(placeholder in line for _key, line in lines), placeholder
    # A .env copied from the example lacks nothing it names.
    assert dv.missing_example_lines(example, example) == []


# --- the bytes of .env ------------------------------------------------------------------------------------------------

def test_every_byte_already_in_env_stays_and_the_lines_go_at_the_end():
    before = ("\ufeff# Generated by dockvault.py for https://vault.example.com/\n"
              "ENCRYPTION_KEY='a2V5'\n"
              "ALLOWED_HOSTS='vault.example.com'\n"
              "  SFTP_HOST_PORT = 2200   # mine\n"
              "WEB_HOST_PORT=8443").encode("utf-8")            # no line end after the last line
    after, added = dv.add_missing_example_lines(before, EXAMPLE, DAY)
    assert after.startswith(before)
    # The last line ended first, then an empty line, the dated comment and the keys in .env.example's order.
    assert after[len(before):].decode("utf-8") == "\n".join(
        ["", "", HEADER, "# COMPOSE_PROFILES=combined", "WEB_BIND=", "# SERVER_NAME=vault.example.com",
         "# PLAN_MAX_USERS=-1", "# BRAND_APP_NAME=My Vault", ""])
    assert [key for key, _line in added] == ["COMPOSE_PROFILES", "WEB_BIND", "SERVER_NAME", "PLAN_MAX_USERS",
                                             "BRAND_APP_NAME"]
    # What the tool and Compose read: the lines that were there, and WEB_BIND empty.
    env = dv.parse_env(after.decode("utf-8"))
    assert env["ENCRYPTION_KEY"] == "a2V5" and env["SFTP_HOST_PORT"] == "2200" and env["WEB_HOST_PORT"] == "8443"
    assert env["WEB_BIND"] == "" and "SERVER_NAME" not in env and "COMPOSE_PROFILES" not in env


@pytest.mark.parametrize("newline", ["\r\n", "\n"])
def test_the_new_lines_end_as_the_lines_of_env_do(newline):
    before = newline.join(["COMPOSE_PROFILES=combined", "ADMIN_USERNAME='admin'", ""]).encode("utf-8")
    after, added = dv.add_missing_example_lines(before, EXAMPLE, DAY)
    assert added and after.startswith(before)
    tail = after[len(before):].decode("utf-8")
    assert tail.startswith(newline + HEADER + newline) and tail.endswith(newline)
    if newline == "\r\n":
        assert "\n" not in tail.replace("\r\n", "")
    else:
        assert "\r" not in tail


def test_a_second_run_adds_nothing():
    once, added = dv.add_missing_example_lines(b"COMPOSE_PROFILES=combined\r\n", EXAMPLE, DAY)
    assert added
    assert dv.add_missing_example_lines(once, EXAMPLE, "2027-01-01") == (once, [])


# --- through update ---------------------------------------------------------------------------------------------------

UPDATE_EXAMPLE = EXAMPLE + "ENCRYPTION_KEY=your_fernet_key_here\nDEPLOYMENT_ID=\n"
ENV_LINES = ("ENCRYPTION_KEY='a2V5'", "DEPLOYMENT_ID=ab12cd34")


def _tool(tmp_path, monkeypatch, example=UPDATE_EXAMPLE):
    tool = _deployment(tmp_path, monkeypatch, env_lines=ENV_LINES)
    (tmp_path / ".env.example").write_text(example, encoding="utf-8", newline="")
    monkeypatch.setattr(tool, "_network_gateways", lambda: [])
    monkeypatch.setattr(tool, "_print_sign_in_lines", lambda env: None)
    monkeypatch.setattr(dv, "_today", lambda: DAY)
    return tool


def _run_update(tool, **given):
    args = dict(tag="v0.2.0", source=False, yes=True, non_interactive=True, dry_run=False, backup_verified=False)
    args.update(given)
    tool.update(argparse.Namespace(**args))


def test_update_adds_the_keys_env_lacks_and_says_which(tmp_path, monkeypatch, capsys):
    tool = _tool(tmp_path, monkeypatch)
    _run_update(tool)
    text = (tmp_path / ".env").read_text(encoding="utf-8")
    env = dv.parse_env(text)
    assert env["DOCKVAULT_IMAGE"].endswith(":v0.2.0") and env["ENCRYPTION_KEY"] == "a2V5"
    assert env["DEPLOYMENT_ID"] == "ab12cd34" and env["WEB_BIND"] == ""
    assert text.endswith("\n".join([HEADER, "WEB_BIND=", "# WEB_HOST_PORT=443", "# SERVER_NAME=vault.example.com",
                                    "# PLAN_MAX_USERS=-1", "# BRAND_APP_NAME=My Vault", ""]))
    assert "your_fernet_key_here" not in text and text.count("DEPLOYMENT_ID") == 1
    out = " ".join(capsys.readouterr().out.split())           # as said, whatever the wrapping
    assert ("Added to the end of .env 5 settings that .env.example names and .env did not have (no line already in "
            ".env changed): empty, which means the same as no line and stops Docker Compose warning that it is not "
            "set: WEB_BIND commented out, so nothing changes until you remove the #: WEB_HOST_PORT, SERVER_NAME, "
            "PLAN_MAX_USERS, BRAND_APP_NAME .env.example says what each one does.") in out, out
    # The keys go in before the new version starts, so Compose reads them when it does.
    assert out.index("Added to the end of .env") < out.index("Update to v0.2.0: healthy.")

    # A second update adds nothing, and says nothing of it.
    _run_update(tool)
    assert (tmp_path / ".env").read_text(encoding="utf-8") == text
    assert "Added to the end of .env" not in capsys.readouterr().out


@pytest.mark.parametrize("first", ["dry run", "failed pull"])
def test_nothing_is_added_before_the_version_changes(tmp_path, monkeypatch, first):
    tool = _tool(tmp_path, monkeypatch)
    before = (tmp_path / ".env").read_bytes()
    if first == "dry run":
        _run_update(tool, dry_run=True)
    else:
        def run_dc(*args, **kw):
            return argparse.Namespace(returncode=1 if args[:1] == ("pull",) else 0, stdout="", stderr="")
        monkeypatch.setattr(tool, "_run_dc", run_dc)
        with pytest.raises(SystemExit):
            _run_update(tool)
        monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: argparse.Namespace(returncode=0, stdout="", stderr=""))
    assert (tmp_path / ".env").read_bytes() == before
    # The update that does change the version adds them.
    _run_update(tool)
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["WEB_BIND"] == ""


def test_the_source_path_takes_the_keys_from_the_example_it_checked_out(tmp_path, monkeypatch):
    tool = _tool(tmp_path, monkeypatch, example="OLD_ONLY_SETTING=\n")
    checked_out = []

    def run(cmd, *args, **kw):
        if list(cmd[:2]) != ["git", "checkout"]:
            raise OSError("only git checkout runs in this test")
        checked_out.append(cmd[2])
        (tmp_path / ".env.example").write_text("WEB_BIND=\n# SERVER_NAME=vault.example.com\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(dv.subprocess, "run", run)
    _run_update(tool, source=True)
    assert checked_out == ["v0.2.0"]
    text = (tmp_path / ".env").read_text(encoding="utf-8")
    assert text.endswith("\n".join([HEADER, "WEB_BIND=", "# SERVER_NAME=vault.example.com", ""]))
    assert "OLD_ONLY_SETTING" not in text
