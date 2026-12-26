"""Live: a vault started before its database waits for it, without exiting or being restarted.

After a host restarts, Docker starts the vault and its database together, whatever compose's
depends_on says. The start-up check connected once; a database that did not answer stopped the
process, the one-container launcher stopped the container, and Docker started it again. This starts
the stack's own image in throwaway containers, made from the stack's web container (same image,
environment and network), each with a throwaway database of its own and Docker's restart policy:

- the one-container shape (web and SFTP), with its database created but not yet started (no name to
  reach), started twelve seconds later;
- the one-container shape again, with its database stopped (no name to reach) and started about
  ninety seconds later, after the launcher's old one-minute wait for the web app: SFTP must start
  only once the web app's start is done;
- the SFTP process alone, with its database's server process stopped (SIGSTOP), so a connection is
  accepted and then times out, as it did after a host restart ("timeout expired"); continued
  (SIGCONT) fifteen seconds later.

Each must start and serve without exiting: Docker's restart count stays 0. And one start that must not
wait: the SFTP process alone, given no database password where the database asks for one, stops at
once. The stack itself, its
database included, is not touched. Every container made here is removed with its anonymous volumes.

A throwaway database serves plain text (it has no certificate), so the vault made here runs with
INTERNAL_TLS off whatever the stack's says. Its cache is then the stack's, which serves TLS only while
the stack's INTERNAL_TLS is on: the vault serves without it, and what is checked here is the database.

The vault made here is a company one, with SFTP, whatever the stack's DEPLOYMENT_PROFILE says: a personal deployment
offers no SFTP and refuses to start one.

Two cases run with INTERNAL_TLS on, where the stack's is on too. In one, the throwaway database serves TLS with a
certificate of an authority made here for its name, and the vault trusts that authority and the stack's (for the
stack's cache), so it waits for the database and then reaches it over encrypted connections. In the other, the
certificate comes from the same kind of trusted authority but names another host: the vault must refuse it at once
and never reach the database, which only a client that checks the name does (verify-full; one that only encrypts,
or checks only the authority, connects).
"""
from __future__ import annotations

import datetime
import json
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from urllib.parse import urlsplit, urlunsplit

import pytest

from _account_change_helpers import API, DB
from _throwaway_stack import read_only_bind
from conftest import skip_if_container_absent

pytestmark = [pytest.mark.integration, pytest.mark.docker]

_HEALTH = ("import urllib.request,sys;"
           "sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=5).status==200 "
           "else 1)")
_SSH_BANNER = ("import socket,sys;s=socket.create_connection(('127.0.0.1',2222),timeout=5);"
               "sys.exit(0 if s.recv(64).startswith(b'SSH-2.0-') else 1)")


def _docker(*args, timeout=60):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _inspect(name):
    r = _docker("inspect", name)
    if r.returncode != 0 and "No such object" in (r.stderr or ""):
        pytest.skip(f"no {name} container on this host")
    assert r.returncode == 0, r.stderr[:300]
    return json.loads(r.stdout)[0]


def _env_file(lines):
    """The environment carries the deployment's secrets: a file only this user reads, removed by the
    caller as soon as the container is made."""
    handle, path = tempfile.mkstemp(prefix="db-wait-", suffix=".env")
    with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
        stream.write("\n".join(lines) + "\n")
    return path


class _Pair:
    """A throwaway database, and a vault from the stack's image pointed at it."""

    def __init__(self):
        r = _docker("exec", API, "true")
        skip_if_container_absent(r, API)
        self.api, self.db = _inspect(API), _inspect(DB)
        self.network = next(iter(self.api["NetworkSettings"]["Networks"]))
        tag = uuid.uuid4().hex[:6]
        self.db_name = f"{DB}-wait-probe-{tag}"
        self.vault_name = f"{API}-wait-probe-{tag}"
        self.made = []

    def create_database(self, tls=None):
        """Made, not started. With ``tls`` (a folder holding server.pem and server-key.pem), it serves TLS with
        them: copied for the postgres user, as the compose files do, before the image's own entrypoint."""
        keep = ("POSTGRES_USER=", "POSTGRES_PASSWORD=", "POSTGRES_DB=")
        env = _env_file([e for e in self.db["Config"]["Env"] if e.startswith(keep)])
        extra = []
        if tls:
            extra = [*read_only_bind(tls, "/tls-probe"), "--entrypoint", "/bin/sh"]
        self.made.append(self.db_name)                 # before: a create that fails or times out can leave it made
        try:
            r = _docker("create", "--name", self.db_name, "--env-file", env,
                        "--network", self.network, *extra, self.db["Config"]["Image"],
                        *(["-c", _SERVE_TLS] if tls else []), timeout=120)
        finally:
            os.unlink(env)
        assert r.returncode == 0, r.stderr[:300]

    def start_database(self):
        r = _docker("start", self.db_name)
        assert r.returncode == 0, r.stderr[:300]

    def wait_database_ready(self, deadline=90):
        end = time.monotonic() + deadline
        while time.monotonic() < end:
            if _docker("exec", self.db_name, "pg_isready", "-h", "127.0.0.1", "-U", "sftp_user", "-d", "sftp_db").returncode == 0:
                return
            time.sleep(2)
        pytest.fail("the throwaway database never became ready")

    def run_vault(self, *command, extra_env=(), restart="unless-stopped", with_password=True, mounts=()):
        env = []
        replaced = tuple(entry.split("=", 1)[0] + "=" for entry in extra_env)
        for entry in self.api["Config"]["Env"]:
            if entry.startswith(("HOSTNAME=", "PGPASSWORD=", "INTERNAL_TLS=", "DEPLOYMENT_PROFILE=", "ADMIN_SURFACE=",
                                 *replaced)):
                continue
            if entry.startswith("DATABASE_URL="):
                url = urlsplit(entry.split("=", 1)[1])
                credentials, _, hostport = url.netloc.rpartition("@")
                if not with_password:
                    credentials = credentials.partition(":")[0]
                port = hostport.rpartition(":")[2] if ":" in hostport else "5432"
                entry = "DATABASE_URL=" + urlunsplit(
                    url._replace(netloc=f"{credentials}@{self.db_name}:{port}"))
            env.append(entry)
        if "INTERNAL_TLS=" not in replaced:
            env.append("INTERNAL_TLS=off")              # the throwaway database has no certificate
        env.extend(extra_env)
        path = _env_file(env)
        self.made.append(self.vault_name)              # before: a run that fails to start it still made it
        try:
            r = _docker("run", "-d", "--name", self.vault_name, "--restart", restart,
                        "--env-file", path, "--network", self.network, *mounts, self.api["Config"]["Image"],
                        *command, timeout=120)
        finally:
            os.unlink(path)
        assert r.returncode == 0, r.stderr[:300]
        self.started_at = self.state()["StartedAt"]

    def state(self):
        info = _inspect(self.vault_name)
        return {**info["State"], "RestartCount": info["RestartCount"]}

    def logs(self):
        r = _docker("logs", self.vault_name, timeout=60)
        return (r.stdout or "") + (r.stderr or "")

    def launcher_lines(self):
        """The one-container launcher's output, in order: it passes on every line of both
        processes, each tagged with the process's name, on its own standard output."""
        r = _docker("logs", self.vault_name, timeout=60)
        return (r.stdout or "").splitlines()

    def assert_never_restarted(self):
        state = self.state()
        assert state["RestartCount"] == 0 and state["StartedAt"] == self.started_at, (
            f"the vault stopped and Docker started it again (restarts: {state['RestartCount']}):\n"
            + self.logs()[-3000:])
        assert state["Running"], f"the vault is not running:\n{self.logs()[-3000:]}"

    def wait_inside(self, script, deadline, what):
        end = time.monotonic() + deadline
        while time.monotonic() < end:
            self.assert_never_restarted()
            if _docker("exec", self.vault_name, "python", "-c", script).returncode == 0:
                return
            time.sleep(3)
        pytest.fail(f"the vault never {what}:\n{self.logs()[-3000:]}")

    def remove(self):
        for name in reversed(self.made):
            _docker("rm", "-fv", name)


# The database's entrypoint with a certificate: the key copied for the postgres user (PostgreSQL refuses a key others
# can read, and the mounted copy is root's), then the image's own entrypoint, with TLS on.
_SERVE_TLS = ("set -eu; d=/tmp/tls-probe; mkdir -p $d; cp /tls-probe/server.pem /tls-probe/server-key.pem $d/; "
              "chown -R postgres:postgres $d; chmod 700 $d; chmod 600 $d/server-key.pem; "
              "exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=$d/server.pem "
              "-c ssl_key_file=$d/server-key.pem")


def _authority_for(name, folder):
    """An authority made for this test, and a certificate from it for ``name`` (the database's host), in ``folder``:
    ca.pem, server.pem, server-key.pem."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    start, end = now - datetime.timedelta(minutes=5), now + datetime.timedelta(days=1)
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "database wait probe authority")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                       crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    server = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
              .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(start).not_valid_after(end)
              .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
              .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
              .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    for file, data in (("ca.pem", ca.public_bytes(pem)), ("server.pem", server.public_bytes(pem)),
                       ("server-key.pem", key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                            serialization.NoEncryption()))):
        with open(os.path.join(folder, file), "wb") as handle:
            handle.write(data)
        os.chmod(os.path.join(folder, file), 0o644)
    os.chmod(folder, 0o755)


@pytest.fixture
def pair():
    p = _Pair()
    try:
        yield p
    finally:
        p.remove()


def test_the_one_container_vault_waits_for_a_database_that_starts_after_it(pair):
    pair.create_database()                               # made, not started: no name to reach yet
    pair.run_vault("python", "run_combined.py", extra_env=["RUN_SFTP=true"])

    time.sleep(12)
    pair.assert_never_restarted()
    assert "The database cannot be reached yet" in pair.logs(), pair.logs()[-3000:]

    pair.start_database()
    pair.wait_inside(_HEALTH, 180, "served the web app")
    pair.wait_inside(_SSH_BANNER, 120, "served SFTP")
    pair.assert_never_restarted()
    logs = pair.logs()
    assert "The database answered after" in logs
    assert "exited with code" not in logs and "Traceback" not in logs, logs[-3000:]


def test_in_one_container_sftp_starts_only_after_a_web_start_that_waited_long(pair):
    """A database that answers about ninety seconds after the vault started: after the launcher's
    old one-minute wait for the web app, within the web app's own wait for its database. SFTP must
    start only once the web app's start, its schema step included, is done."""
    pair.create_database()
    pair.start_database()
    pair.wait_database_ready()            # initialised now, so its later start is quick
    assert _docker("stop", pair.db_name).returncode == 0     # stopped: no name to reach
    pair.run_vault("python", "run_combined.py", extra_env=["RUN_SFTP=true", "LOG_LEVEL=INFO"])

    end = time.monotonic() + 90
    while time.monotonic() < end:
        pair.assert_never_restarted()
        time.sleep(5)
    lines = pair.launcher_lines()
    assert any(line.startswith("[web] The database cannot be reached yet") for line in lines), lines[-40:]
    assert not any(line.startswith("[sftp]") for line in lines), (
        "SFTP started while the web app was still waiting for its database:\n" + "\n".join(lines[-40:]))

    pair.start_database()
    pair.wait_inside(_HEALTH, 120, "served the web app")
    pair.wait_inside(_SSH_BANNER, 120, "served SFTP")
    pair.assert_never_restarted()
    lines = pair.launcher_lines()
    text = "\n".join(lines[-60:])
    assert not any("starting SFTP anyway" in line for line in lines), text
    web_ready = next(i for i, line in enumerate(lines)
                     if line.startswith("[web]") and "Application startup complete" in line)
    first_sftp = next(i for i, line in enumerate(lines) if line.startswith("[sftp]"))
    assert any(line.startswith("[web] The database answered after") for line in lines[:web_ready]), text
    assert first_sftp > web_ready, "SFTP started before the web app's start was done:\n" + text
    logs = pair.logs()
    assert "exited with code" not in logs and "Traceback" not in logs, logs[-3000:]


def test_the_sftp_process_waits_for_a_database_that_does_not_answer_yet(pair):
    pair.create_database()
    pair.start_database()
    pair.wait_database_ready()
    # Stopped, not removed: the connection is accepted by the kernel and never answered.
    assert _docker("kill", "--signal", "STOP", pair.db_name).returncode == 0
    try:
        pair.run_vault("python", "-m", "app.sftp.sftp_server")
        time.sleep(15)
        pair.assert_never_restarted()
        assert "The database cannot be reached yet (timeout expired)" in pair.logs(), pair.logs()[-3000:]
    finally:
        _docker("kill", "--signal", "CONT", pair.db_name)
    pair.wait_inside(_SSH_BANNER, 90, "served SFTP")
    pair.assert_never_restarted()
    assert "[sftp] The database answered after" in pair.logs()


def test_a_start_the_client_library_cannot_make_stops_at_once(pair):
    """No password given, where the database asks for one: the client library refuses the connection
    itself, without a word from the server. That is not a database that cannot be reached yet, so it
    is not waited for: the start stops at once, with the library's own words."""
    pair.create_database()
    pair.start_database()
    pair.wait_database_ready()
    pair.run_vault("python", "-m", "app.sftp.sftp_server", restart="no", with_password=False)
    end = time.monotonic() + 60
    while time.monotonic() < end and pair.state()["Running"]:
        time.sleep(1)
    info = _inspect(pair.vault_name)
    state = info["State"]
    logs = pair.logs()
    assert not state["Running"], "the start is still waiting:\n" + logs[-3000:]
    assert state["ExitCode"] != 0, logs[-3000:]
    assert "fe_sendauth: no password supplied" in logs, logs[-3000:]
    assert "cannot be reached yet" not in logs, logs[-3000:]
    started = _docker_time(state["StartedAt"])
    finished = _docker_time(state["FinishedAt"])
    assert finished - started < 30, f"the start took {finished - started:.0f} s to stop"


def _docker_time(text):
    """Seconds since the epoch of one of Docker's RFC 3339 times (nanoseconds, 'Z')."""
    from datetime import datetime
    head, _, fraction = text.rstrip("Z").partition(".")
    return datetime.fromisoformat(f"{head}.{(fraction + '000000')[:6]}+00:00").timestamp()


def _tls_folder_or_skip(pair, name):
    """A folder holding a certificate for ``name`` from an authority made here, and a ca.pem the vault trusts: that
    authority (for the database) and the stack's (for its cache). Skipped when the stack runs with INTERNAL_TLS off,
    as its cache then serves plain text. The caller removes the folder."""
    api_env = dict(entry.split("=", 1) for entry in pair.api["Config"]["Env"] if "=" in entry)
    if (api_env.get("INTERNAL_TLS") or "off").strip().lower() not in ("on", "true", "1", "yes"):
        pytest.skip("the stack runs with INTERNAL_TLS off: its cache serves plain text")
    stack_authority = _docker("exec", API, "cat", api_env.get("INTERNAL_TLS_CA_FILE") or "/app/tls/ca.pem")
    assert stack_authority.returncode == 0, stack_authority.stderr[:300]
    folder = tempfile.mkdtemp(prefix="db-wait-tls-")
    _authority_for(name, folder)
    with open(os.path.join(folder, "ca.pem"), "a", encoding="utf-8") as handle:
        handle.write(stack_authority.stdout)
    return folder


def _with_tls(folder):
    """What a vault copy is given to reach the database and the cache over TLS with the authorities in ``folder``."""
    return {"extra_env": ["INTERNAL_TLS=on", "INTERNAL_TLS_CA_FILE=/tls-probe/ca.pem"],
            "mounts": read_only_bind(folder, "/tls-probe")}


def test_with_encryption_on_the_vault_waits_for_a_database_that_starts_after_it_and_verifies_it(pair):
    """INTERNAL_TLS on: the start-up wait and every later connection go over TLS, against a database made and started
    only after the vault. That the server's name is checked too (verify-full) is shown by the next test."""
    folder = _tls_folder_or_skip(pair, pair.db_name)
    try:
        pair.create_database(tls=folder)                 # made, not started: no name to reach yet
        tls = _with_tls(folder)
        pair.run_vault("python", "run_combined.py", extra_env=["RUN_SFTP=true", *tls["extra_env"]],
                       mounts=tls["mounts"])

        time.sleep(12)
        pair.assert_never_restarted()
        assert "The database cannot be reached yet" in pair.logs(), pair.logs()[-3000:]

        pair.start_database()
        pair.wait_inside(_HEALTH, 180, "served the web app")
        pair.wait_inside(_SSH_BANNER, 120, "served SFTP")
        pair.assert_never_restarted()
        logs = pair.logs()
        assert "The database answered after" in logs
        assert "exited with code" not in logs and "Traceback" not in logs, logs[-3000:]
        # Every connection of the vault to the database is encrypted, as the database itself says.
        counted = _docker("exec", pair.db_name, "psql", "-U", "sftp_user", "-d", "sftp_db", "-Atc",
                          "select count(*), count(*) filter (where s.ssl) from pg_stat_activity a "
                          "join pg_stat_ssl s using (pid) where a.usename = 'sftp_user' and a.client_addr is not null")
        assert counted.returncode == 0, counted.stderr[:300]
        total, encrypted = (int(n) for n in counted.stdout.strip().split("|"))
        assert total > 0 and encrypted == total, counted.stdout
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def test_with_encryption_on_the_vault_refuses_a_database_whose_certificate_names_another_host(pair):
    """INTERNAL_TLS on, and a database whose certificate comes from an authority the vault trusts but names another
    host: the vault checks the name (verify-full), so its start stops at once, with the client library's words, and
    never reaches the database. A client that only encrypts (prefer, require), or checks only the authority
    (verify-ca), would connect and keep running. A mismatch taken for a database that is not reachable yet would wait
    and say so. The database is ready before the vault starts, so a vault that reaches it never waits: whether it
    does is read from its state and exit code, not from the wait's own words."""
    folder = _tls_folder_or_skip(pair, "elsewhere")
    try:
        pair.create_database(tls=folder)
        pair.start_database()
        pair.wait_database_ready()
        pair.run_vault("python", "-m", "app.sftp.sftp_server", restart="no", **_with_tls(folder))
        end = time.monotonic() + 60
        while time.monotonic() < end and pair.state()["Running"]:
            time.sleep(1)
        state = _inspect(pair.vault_name)["State"]
        logs = pair.logs()
        assert not state["Running"], "the vault reached the database, or is still trying:\n" + logs[-3000:]
        assert state["ExitCode"] != 0, logs[-3000:]
        assert "does not match host name" in logs, logs[-3000:]
        assert "cannot be reached yet" not in logs, logs[-3000:]
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def test_a_container_whose_docker_command_fails_is_still_removed(monkeypatch):
    """docker create, or a docker run whose container then fails to start, can leave the container made; a timeout
    can too. So each name is recorded for removal before its command runs."""
    import sys
    pair = _Pair.__new__(_Pair)
    pair.made, pair.network, pair.db_name, pair.vault_name = [], "wait-net", "wait-db", "wait-vault"
    pair.db = {"Config": {"Env": [], "Image": "database-image"}}
    pair.api = {"Config": {"Env": [], "Image": "vault-image"}}
    monkeypatch.setattr(sys.modules[__name__], "_docker",
                        lambda *a, **k: subprocess.CompletedProcess(list(a), 125, "", "failed to start"))
    for make in (pair.create_database, pair.run_vault):
        with pytest.raises(AssertionError):
            make()
    assert pair.made == ["wait-db", "wait-vault"]
