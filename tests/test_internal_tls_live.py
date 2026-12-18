"""Encrypted database and cache connections on a running stack (docs/design/database-and-cache-encryption.md).

One throwaway stack on the image under test, booted the way an install from before 0.40.0 runs (no INTERNAL_TLS
line, no cache password), with data in it. It is then turned on the way dockvault.py does it after an update: a cache
password and INTERNAL_TLS=on written to .env, the certificates made by the image itself (dockvault.py's run_tls_maker),
the stack recreated on the same volumes. The tests then check that the data is all there, that the vault reaches the
database and the cache over TLS 1.3 only, that a plain-text connection, a certificate from another authority and a
cache client without the password are refused, and that the password is on no command line.

The stack is made and removed by exact name (tests/_throwaway_stack.py); dockvault.py itself is not run against it,
because its compose files give the containers the fixed names a running deployment on the same host has. The order
dockvault.py follows, and the way it puts .env back when the vault does not come back, are tested offline in
test_dockvault_internal_tls.py.
"""
import base64
import importlib.util
import io
import os
import secrets
import shutil
import time
import uuid
from pathlib import Path

import pytest
import requests

from conftest import host_cannot_take_a_stack
from _throwaway_stack import compose_command, refuse_volumes_in_use, run, stack_volumes, tear_down

pytestmark = [pytest.mark.integration, pytest.mark.docker, pytest.mark.slow]

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("dockvault_internal_tls_live", REPO / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

MARKER = "kept-across-the-turn-on"


def _candidate_image():
    """The image the running stack was started from, so the stack here runs this tree."""
    api = os.environ.get("VAULT_API_CONTAINER")
    if not api:
        pytest.skip("VAULT_API_CONTAINER is unset: the image under test is not known")
    out = run(["docker", "inspect", api, "--format", "{{.Config.Image}}"], timeout=60)
    if out.returncode != 0 or not out.stdout.strip():
        pytest.skip(f"cannot inspect {api}")
    return out.stdout.strip()


def _write_env(workdir, env):
    with io.open(os.path.join(workdir, ".env"), "w", newline="\n") as handle:
        handle.write("\n".join(f"{k}={v}" for k, v in env.items()) + "\n")


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    gen = _stack(tmp_path_factory)
    try:
        yield next(gen)
    finally:
        gen.close()


def _stack(tmp_path_factory):
    image = _candidate_image()
    project = f"itls{uuid.uuid4().hex[:8]}"
    workdir = str(tmp_path_factory.mktemp(project))
    port = 31700 + (int(uuid.uuid4().hex[:4], 16) % 200)
    shutil.copytree(REPO / "deploy", os.path.join(workdir, "deploy"))
    env = {
        "VAULT_DB_PASSWORD": secrets.token_hex(16),
        "ENCRYPTION_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
        "JWT_SECRET_KEY": secrets.token_hex(32),
        "ADMIN_USERNAME": "admin",
        "ADMIN_EMAIL": "admin@example.com",
        "ADMIN_PASSWORD": secrets.token_hex(16),
        "VAULT_VOLUME_PREFIX": project,
        "ENVIRONMENT": "production",
        "RATE_LIMIT_LOGIN_ATTEMPTS": "2000",
        "RATE_LIMIT_API_AUTH": "2000",
    }
    _write_env(workdir, env)
    with io.open(os.path.join(workdir, "round.override.yml"), "w", newline="\n") as handle:
        handle.write(
            "services:\n"
            f"  vault-db:\n    container_name: {project}-db\n"
            f"  vault-redis:\n    container_name: {project}-redis\n"
            f"  vault-api:\n    container_name: {project}-api\n"
            f"    image: {image}\n    build: !reset null\n"
            f"    ports: !override\n      - \"127.0.0.1:{port}:8000\"\n"
            f"  vault-sftp:\n    container_name: {project}-sftp\n"
            f"    image: {image}\n    build: !reset null\n"
            f"    ports: !override\n      - \"127.0.0.1:{port + 1}:2222\"\n")

    def compose(*args, timeout=600):
        return run(compose_command(project, workdir, "round.override.yml") + list(args), cwd=workdir,
                   timeout=timeout)

    def wait_healthy(timeout=300):
        deadline = time.time() + timeout
        while time.time() < deadline:
            out = run(["docker", "inspect", f"{project}-api", "--format", "{{.State.Health.Status}}"], timeout=30)
            if out.stdout.strip() == "healthy":
                return True
            time.sleep(4)
        return False

    def up(what):
        started = compose("up", "-d", "--force-recreate")
        healthy = wait_healthy() if started.returncode == 0 else False
        if started.returncode != 0 or not healthy:
            note = f"rc={started.returncode}, healthy={healthy}: {(started.stderr or '')[-400:]}"
            if host_cannot_take_a_stack(started):
                pytest.skip(f"this host cannot take another stack right now: {note}")
            logs = compose("logs", "--no-color", "--tail", "60", timeout=120).stdout or ""
            pytest.fail(f"the stack did not come up {what} ({note})\n{logs[-3000:]}")

    def psql(sql):
        out = run(["docker", "exec", f"{project}-db", "psql", "-U", "sftp_user", "-d", "sftp_db", "-tAc", sql],
                  timeout=60)
        assert out.returncode == 0, f"psql failed: {out.stderr[:300]}"
        return out.stdout.strip()

    volumes = stack_volumes(compose)
    refuse_volumes_in_use(volumes, project)
    left = None
    try:
        # As an install from before 0.40.0 runs: no INTERNAL_TLS line, no cache password. The tls folders are made
        # first, as the tool's start does (a start by hand, which leaves them to Docker, is in
        # test_dockvault_internal_tls_live.py).
        dv.prepare_tls_folders(workdir)
        up("without INTERNAL_TLS")
        assert psql("show ssl") == "off"
        psql(f"create table tls_turn_on_marker (note text); insert into tls_turn_on_marker values ('{MARKER}')")
        before = psql("select count(*) || ':' || min(id::text) from users")
        signed_in = requests.post(f"http://127.0.0.1:{port}/auth/login", timeout=30,
                                  json={"username": "admin", "password": env["ADMIN_PASSWORD"]})
        assert signed_in.status_code == 200, signed_in.text[:300]

        # Turned on as dockvault.py does it: the password and the switch in .env, the certificates made by the image
        # itself, the stack recreated on the same volumes.
        env["REDIS_PASSWORD"] = secrets.token_hex(24)
        env["INTERNAL_TLS"] = "on"
        _write_env(workdir, env)
        tls_dir = os.path.join(workdir, dv.TLS_DIR)
        answer, why = dv.run_tls_maker(image, tls_dir)
        assert why is None and answer["usable"], why
        assert sorted(answer["changed"]) == ["authority", "vault-db", "vault-redis"]
        up("with INTERNAL_TLS=on")
        yield {"project": project, "port": port, "env": env, "psql": psql, "before": before}
    finally:
        left = tear_down(compose, volumes, project)
    assert not left, f"the stack left these behind: {left}"


def _in_container(stack, service, *argv, stdin=None):
    """Run ``argv`` in the stack's ``service`` container (db, redis, api or sftp)."""
    return run(["docker", "exec", *(["-i"] if stdin is not None else []), f"{stack['project']}-{service}", *argv],
               input=stdin, timeout=60)


def test_the_data_is_all_there_after_the_turn_on(stack):
    assert stack["psql"]("show ssl") == "on"
    assert stack["psql"]("select note from tls_turn_on_marker") == MARKER
    assert stack["psql"]("select count(*) || ':' || min(id::text) from users") == stack["before"]
    r = requests.post(f"http://127.0.0.1:{stack['port']}/auth/login", timeout=30,
                      json={"username": "admin", "password": stack["env"]["ADMIN_PASSWORD"]})
    assert r.status_code == 200, r.text[:300]


def test_the_vault_reaches_the_database_and_the_cache_over_tls_only(stack):
    health = requests.get(f"http://127.0.0.1:{stack['port']}/health", timeout=30).json()
    assert health.get("database") == "connected" and health.get("redis") == "connected", health
    rows = stack["psql"]("select s.ssl || '|' || s.version from pg_stat_ssl s join pg_stat_activity a using (pid) "
                         "where a.client_addr is not null and a.usename = 'sftp_user'").splitlines()
    assert rows, "no connection of the vault to the database over the network"
    assert set(rows) == {"true|TLSv1.3"}, rows
    # The cache's plain port is closed (below), so every client listed here came in over TLS.
    clients = _in_container(stack, "redis", "redis-cli", "client", "list")
    assert clients.returncode == 0 and clients.stdout.count("id=") >= 2, clients.stderr[-300:]


def test_the_vault_itself_says_it_reaches_both_encrypted(stack):
    """What dockvault.py asks before it keeps encryption on: the vault's own clients, in each vault container."""
    import json
    for service in ("api", "sftp"):
        out = _in_container(stack, service, "python", "-m", "app.core.internal_tls", "probe")
        lines = [line for line in out.stdout.splitlines() if line.startswith("{")]
        assert out.returncode == 0 and lines, (service, out.stdout[-300:], out.stderr[-300:])
        said = json.loads(lines[-1])
        assert said == {"internal_tls": True, "database": {"ok": True, "ssl": True, "version": "TLSv1.3"},
                        "cache": {"ok": True}}, (service, said)


def test_the_sftp_server_s_listener_reaches_the_cache(stack):
    """The SFTP server keeps a subscription to the cache for ended sessions: with the plain port closed, that it is
    connected at all means it came in over TLS with the password."""
    inspected = run(["docker", "inspect", f"{stack['project']}-sftp", "--format",
                     "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}"], timeout=60)
    addresses = inspected.stdout.split()
    assert addresses, inspected.stderr[-300:]
    deadline, listed = time.time() + 60, ""
    while time.time() < deadline:
        listed = _in_container(stack, "redis", "redis-cli", "client", "list").stdout
        if any(f"addr={ip}:" in listed and "sub=1" in line for line in listed.splitlines() for ip in addresses
               if f"addr={ip}:" in line):
            return
        time.sleep(3)
    pytest.fail(f"no subscription from the SFTP container ({addresses}) in the cache's client list")


def test_a_plain_text_connection_is_refused(stack):
    password = stack["env"]["VAULT_DB_PASSWORD"]
    plain = _in_container(stack, "db", "env", f"PGPASSWORD={password}", "psql", "-tAc", "select 1",
                          "host=vault-db user=sftp_user dbname=sftp_db sslmode=disable")
    assert plain.returncode != 0 and "no encryption" in plain.stderr, plain.stderr[-300:]
    cache = _in_container(stack, "redis", "/usr/local/bin/redis-cli", "-h", "vault-redis", "-p", "6379", "ping")
    assert "PONG" not in cache.stdout, "the cache answered in plain text"


def test_a_certificate_from_another_authority_is_refused(stack):
    from app.core import internal_tls
    other, _key = internal_tls.make_authority()
    pem = internal_tls._cert_pem(other).decode()
    for service in ("db", "redis"):
        put = _in_container(stack, service, "sh", "-c", "cat > /tmp/other-ca.pem", stdin=pem)
        assert put.returncode == 0, put.stderr[-300:]
    password = stack["env"]["VAULT_DB_PASSWORD"]
    for ca, ok in (("/tls/ca.pem", True), ("/tmp/other-ca.pem", False)):
        out = _in_container(stack, "db", "env", f"PGPASSWORD={password}", "psql", "-tAc", "select 1",
                            f"host=vault-db user=sftp_user dbname=sftp_db sslmode=verify-full sslrootcert={ca}")
        assert (out.returncode == 0 and out.stdout.strip() == "1") is ok, out.stderr[-300:]
        if not ok:
            assert "certificate verify failed" in out.stderr, out.stderr[-300:]
    script = ('REDISCLI_AUTH="$REDIS_PASSWORD" /usr/local/bin/redis-cli --tls --cacert %s -h vault-redis -p 6379 '
              'ping 2>&1')
    for ca, ok in (("/tls/ca.pem", True), ("/tmp/other-ca.pem", False)):
        out = _in_container(stack, "redis", "sh", "-c", script % ca)
        assert ("PONG" in out.stdout) is ok, out.stdout[-300:]
        if not ok:
            assert "certificate verify failed" in out.stdout, out.stdout[-300:]


def test_the_cache_requires_its_password(stack):
    base = "/usr/local/bin/redis-cli --tls --cacert /tls/ca.pem -h vault-redis -p 6379 ping 2>&1"
    without = _in_container(stack, "redis", "sh", "-c", "unset REDISCLI_AUTH; " + base)
    assert "NOAUTH" in without.stdout and "PONG" not in without.stdout, without.stdout[-300:]
    wrong = _in_container(stack, "redis", "sh", "-c", "REDISCLI_AUTH=not-the-password " + base)
    assert "PONG" not in wrong.stdout, wrong.stdout[-300:]
    right = _in_container(stack, "redis", "sh", "-c", 'REDISCLI_AUTH="$REDIS_PASSWORD" ' + base)
    assert "PONG" in right.stdout, right.stdout[-300:]


def test_the_cache_password_is_on_no_command_line(stack):
    listed = _in_container(stack, "redis", "sh", "-c",
                           "for p in /proc/[0-9]*; do tr '\\0' ' ' < $p/cmdline 2>/dev/null; echo; done")
    assert listed.returncode == 0 and "redis-server" in listed.stdout, listed.stderr[-300:]
    found = stack["env"]["REDIS_PASSWORD"] in listed.stdout
    assert not found, "the cache's password is on a command line in its container"
    inspected = run(["docker", "inspect", f"{stack['project']}-redis", "--format", "{{json .Args}}"], timeout=60)
    found = stack["env"]["REDIS_PASSWORD"] in inspected.stdout
    assert not found, "the cache's password is in the container's arguments"
