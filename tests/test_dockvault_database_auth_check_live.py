"""The checks dockvault.py makes of the running database before it turns encrypted connections on
(docs/design/database-and-cache-encryption.md), against a real PostgreSQL of the image the compose files pin.

While encryption is on, the database uses its own rules: TLS and a password stored for scram-sha-256. So before the
switch the tool asks the database, over its local socket, how it stores the vault's password and whether pg_hba.conf
has rules of its own. A unit test can only feed the tool the answer; this one makes a throwaway database with the
vault's role, gives it a password stored for md5, then none, and a rule of its own, and checks what the tool reads and
that update's own turn-on then changes nothing.

The container has no network and its own name, and is removed by that name; nothing else is touched.
"""
import importlib.util
import re
import secrets
import time
from pathlib import Path

import pytest

from _throwaway_stack import run

pytestmark = [pytest.mark.integration, pytest.mark.docker, pytest.mark.slow]

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("dockvault_database_auth_check_live", REPO / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

HBA = "/var/lib/postgresql/data/pg_hba.conf"


def _pinned_database_image():
    """The database image deploy/docker-compose.yml pins (its vault-db service)."""
    text = (REPO / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
    found = re.search(r"^\s*image:\s*(postgres:\S+@sha256:[0-9a-f]{64})\s*$", text, re.M)
    assert found, "deploy/docker-compose.yml pins no postgres image"
    return found.group(1)


def _psql(name, sql):
    out = run(["docker", "exec", name, "psql", "-v", "ON_ERROR_STOP=1", "-U", dv.PG_USER, "-d", dv.PG_DB, "-Atc",
               sql], timeout=60)
    assert out.returncode == 0, out.stderr[-400:]
    return out.stdout.strip()


@pytest.fixture
def database():
    image = _pinned_database_image()
    if run(["docker", "image", "inspect", image], timeout=60).returncode != 0:
        pulled = run(["docker", "pull", image], timeout=600)
        if pulled.returncode != 0:
            pytest.skip("the pinned database image cannot be had: %s" % pulled.stderr.strip()[-200:])
    name = "vault-auth-check-%s" % secrets.token_hex(4)
    try:
        # Inside the try: a run that fails to start the container, or times out, can still leave it made.
        started = run(["docker", "run", "-d", "--name", name, "--network", "none",
                       "-e", "POSTGRES_USER=%s" % dv.PG_USER, "-e", "POSTGRES_PASSWORD=%s" % secrets.token_hex(16),
                       "-e", "POSTGRES_DB=%s" % dv.PG_DB, image], timeout=120)
        assert started.returncode == 0, started.stderr[-400:]
        deadline = time.monotonic() + 120
        while True:
            logs = run(["docker", "logs", name], timeout=30)
            said = (logs.stdout or "") + (logs.stderr or "")
            # The image's first start runs a temporary server for its init scripts, then the real one.
            if "init process complete" in said and run(["docker", "exec", name, "pg_isready", "-U", dv.PG_USER],
                                                       timeout=30).returncode == 0:
                break
            assert time.monotonic() < deadline, "the throwaway database did not come up:\n" + said[-1500:]
            time.sleep(1)
        yield name
    finally:
        run(["docker", "rm", "-f", "-v", name], timeout=120)


def _tool(tmp_path, monkeypatch, name, text):
    monkeypatch.setattr(dv, "DB_CONTAINER", name)
    (tmp_path / ".env").write_text(text, encoding="utf-8")
    return dv.DockVault(dv.Palette(False), root=str(tmp_path))


def test_the_checks_before_the_switch_read_a_real_database(database, tmp_path, monkeypatch, capsys):
    text = "COMPOSE_PROFILES=combined\nREDIS_PASSWORD=%s\n" % secrets.token_hex(24)
    tool = _tool(tmp_path, monkeypatch, database, text)

    # As the image makes it: the password stored for scram-sha-256, and only the image's own rules.
    assert tool._database_auth_report() == ([], True)

    # A rule of the operator's own (a backup role from another host): its line is named, and update's own turn-on
    # leaves encryption off for the operator to decide, with nothing changed.
    run(["docker", "exec", database, "sh", "-c", "echo 'host all backup_reader samenet scram-sha-256' >> %s"
         % HBA], timeout=60)
    _psql(database, "select pg_reload_conf()")
    line = run(["docker", "exec", database, "sh", "-c", "wc -l < %s" % HBA], timeout=60).stdout.strip()
    assert tool._database_auth_report() == ([line], True)
    assert tool._turn_internal_tls_on(automatic=True) is False
    out = capsys.readouterr().out
    assert "pg_hba.conf has rules of its own (lines %s)" % line in out and "Left unencrypted" in out
    assert (tmp_path / ".env").read_text(encoding="utf-8") == text and not (tmp_path / "tls").exists()

    # The vault's password stored for md5: refused, by update and by tls on alike, with nothing changed.
    _psql(database, "set password_encryption = 'md5'; alter role %s password '%s'"
          % (dv.PG_USER, secrets.token_hex(16)))
    assert tool._database_auth_report() == ([line], False)
    for automatic in (True, False):
        assert tool._turn_internal_tls_on(automatic=automatic) is False
        out = capsys.readouterr().out
        assert "stores the vault's password in an older form (md5)" in out and "Nothing was changed" in out
        assert (tmp_path / ".env").read_text(encoding="utf-8") == text and not (tmp_path / "tls").exists()

    # No password stored at all: said as such, and refused the same way.
    _psql(database, "alter role %s password null" % dv.PG_USER)
    assert tool._database_auth_report() == ([line], None)
    assert tool._turn_internal_tls_on(automatic=False) is False
    assert "stores no password for the vault's role" in capsys.readouterr().out
    assert (tmp_path / ".env").read_text(encoding="utf-8") == text


def test_a_database_that_cannot_be_asked_is_said_and_nothing_changes(tmp_path, monkeypatch, capsys):
    text = "COMPOSE_PROFILES=combined\nREDIS_PASSWORD=%s\n" % secrets.token_hex(24)
    tool = _tool(tmp_path, monkeypatch, "vault-auth-check-absent-%s" % secrets.token_hex(4), text)
    assert tool._database_auth_report() is None
    assert tool._turn_internal_tls_on(automatic=True) is False
    assert "could not be asked how it stores the vault's password" in capsys.readouterr().out
    assert (tmp_path / ".env").read_text(encoding="utf-8") == text and not (tmp_path / "tls").exists()
