"""dockvault.py turning encrypted database and cache connections on, against a running deployment
(docs/design/database-and-cache-encryption.md).

One throwaway deployment of the secure compose files (the split layout) on the image under test, started the way an
operator who runs Compose by hand starts it: no INTERNAL_TLS line, no cache password, and the tls folders made by
Docker itself, owned by root. Data goes in. Then the tool, unchanged, does what update does after moving to 0.40.0
and what tls on, tls renew and tls off do, and each step is checked from outside: the data, the folders' owner, .env,
the marker, and what the database says about the vault's connections.

The steps, in order: the automatic turn-on; tls status; tls renew (once the restart is healthy, the authority it replaced
is trusted no more); tls off; a turn-on whose vault cannot verify the servers (another authority in the file it trusts), which
must put INTERNAL_TLS back and start the deployment again unencrypted; and a switch interrupted after the recreate,
which tls on finishes.

Three things keep the tool off a deployment the host may run, since its compose files give the project and the
containers fixed names: its compose command names this stack's project and an override that gives the containers their
own names and ports, the container names it gives docker exec and docker inspect are mapped to those, and the project it
looks for containers in is this one. Every docker command it runs gets the minimal environment of
tests/_throwaway_stack.py and what the tool adds to its own.
"""
import contextlib
import datetime
import importlib.util
import io
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import threading
import time
import types
import uuid
from pathlib import Path

import pytest

from conftest import host_cannot_take_a_stack
from _throwaway_stack import compose_environment, refuse_volumes_in_use, run, stack_volumes, tear_down

pytestmark = [pytest.mark.integration, pytest.mark.docker, pytest.mark.slow]

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("dockvault_internal_tls_tool_live", REPO / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

MARKER = "kept-across-every-switch"
FIXED = {"vault-db": "db", "vault-redis": "redis", "vault-api": "api", "vault-sftp": "sftp", "vault": "vault"}


def _candidate_image():
    api = os.environ.get("VAULT_API_CONTAINER")
    if not api:
        pytest.skip("VAULT_API_CONTAINER is unset: the image under test is not known")
    out = run(["docker", "inspect", api, "--format", "{{.Config.Image}}"], timeout=60)
    if out.returncode != 0 or not out.stdout.strip():
        pytest.skip(f"cannot inspect {api}")
    return out.stdout.strip()


def _web_certificate(folder):
    """A self-signed certificate for the web server (the secure compose files serve HTTPS), readable by the app."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(key, hashes.SHA256()))
    os.makedirs(folder, mode=0o755, exist_ok=True)
    os.chmod(folder, 0o755)
    with open(os.path.join(folder, "cert.pem"), "wb") as handle:
        handle.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(os.path.join(folder, "key.pem"), "wb") as handle:
        handle.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    os.chmod(os.path.join(folder, "key.pem"), 0o644)


def _refused_by(cafile, cert, key):
    """Whether a client that trusts ``cafile`` and checks the name vault-db refuses a TLS server presenting ``cert``
    (with its ``key``): True when the handshake fails on verification, False when it completes."""
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(15)

    def serve():
        try:
            conn, _ = listener.accept()
            with conn, server.wrap_socket(conn, server_side=True) as tls:
                tls.sendall(b"ok")
        except (ssl.SSLError, OSError):
            pass
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    client = ssl.create_default_context(cafile=cafile)
    try:
        with socket.create_connection(listener.getsockname(), timeout=15) as raw:
            with client.wrap_socket(raw, server_hostname="vault-db") as tls:
                tls.recv(2)
        return False
    except ssl.SSLCertVerificationError:
        return True
    finally:
        thread.join(20)
        listener.close()


def _say(tool, step):
    """Run ``step(tool)`` and return (its result or the SystemExit code, what it printed)."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        try:
            result = step(tool)
        except SystemExit as exc:
            result = ("exit", exc.code)
    return result, buffer.getvalue()


@pytest.fixture(scope="module")
def walk(tmp_path_factory):
    gen = _walk(tmp_path_factory)
    try:
        yield next(gen)
    finally:
        gen.close()


def _walk(tmp_path_factory):
    image = _candidate_image()
    project = f"dvtlsw{uuid.uuid4().hex[:6]}"
    root = str(tmp_path_factory.mktemp(project))
    port = 31900 + (int(uuid.uuid4().hex[:4], 16) % 90) * 2
    shutil.copytree(REPO / "deploy", os.path.join(root, "deploy"))
    shutil.copy(REPO / "docker-compose.secure.yml", root)
    _web_certificate(os.path.join(root, "certs"))
    env = {
        "SERVER_NAME": "localhost",
        "ENCRYPTION_KEY": dv.gen_fernet_key(),
        "JWT_SECRET_KEY": secrets.token_hex(32),
        "VAULT_DB_PASSWORD": secrets.token_hex(16),
        "REDIS_PASSWORD": "",
        "ADMIN_USERNAME": "admin",
        "ADMIN_EMAIL": "admin@example.com",
        "ADMIN_PASSWORD": secrets.token_hex(16),
        "COMPOSE_PROFILES": "split",
        "DOCKVAULT_IMAGE": image,
        "VAULT_VOLUME_PREFIX": project,
        "DEPLOYMENT_ID": project,
        "ALLOWED_HOSTS": f"https://localhost:{port}",
        "WEB_HOST_PORT": str(port),
        "SFTP_HOST_PORT": str(port + 1),
        "RUN_SFTP": "1",
    }
    with io.open(os.path.join(root, ".env"), "w", newline="\n") as handle:
        handle.write("".join(f"{k}={v}\n" for k, v in env.items()))
    override = os.path.join(root, "names.override.yml")
    with io.open(override, "w", newline="\n") as handle:
        handle.write(
            "services:\n"
            f"  vault-db:\n    container_name: {project}-db\n"
            f"  vault-redis:\n    container_name: {project}-redis\n"
            f"  vault:\n    container_name: {project}-vault\n    image: {image}\n    build: !reset null\n"
            f"    ports: !override\n      - \"127.0.0.1:{port}:8000\"\n"
            f"  vault-api:\n    container_name: {project}-api\n    image: {image}\n    build: !reset null\n"
            f"    ports: !override\n      - \"127.0.0.1:{port}:8000\"\n"
            f"  vault-sftp:\n    container_name: {project}-sftp\n    image: {image}\n    build: !reset null\n"
            f"    ports: !override\n      - \"127.0.0.1:{port + 1}:2222\"\n")
    head = ["docker", "compose", "-p", project, "--env-file", os.path.join(root, ".env"),
            "-f", os.path.join(root, "docker-compose.secure.yml"), "-f", override]

    def compose(*args, timeout=600):
        return run(head + list(args), cwd=root, timeout=timeout)

    real_run = subprocess.run

    def docker_run(argv, *a, **kw):
        argv = list(argv)
        if argv[:1] == ["docker"]:
            # Of an environment the tool gives, only what it adds itself: the rest is this process's own, with the
            # settings of the stack under test, which Compose would take over the .env of this deployment.
            added = {k: v for k, v in (kw.get("env") or {}).items() if os.environ.get(k) != v}
            kw["env"] = dict(compose_environment(), **added)
            if argv[1:2] in (["exec"], ["inspect"]):
                argv = argv[:2] + [f"{project}-{FIXED[x]}" if x in FIXED else x for x in argv[2:]]
        return real_run(argv, *a, **kw)

    shim = types.ModuleType("subprocess")
    shim.__dict__.update(subprocess.__dict__)
    shim.run = docker_run
    saved = dv.subprocess
    dv.subprocess = shim
    # Functions that take the runner as a default argument (run=subprocess.run) got the real one when the module was
    # loaded: they get the mapping too, for as long as the walk lasts.
    defaults = []
    for value in list(vars(dv).values()):
        given = getattr(value, "__defaults__", None)
        if isinstance(value, types.FunctionType) and given and any(item is real_run for item in given):
            defaults.append((value, given))
            value.__defaults__ = tuple(docker_run if item is real_run else item for item in given)
    tool = dv.DockVault(dv.Palette(False), root=root)
    tool._dc = lambda *args: head + list(args)
    # The tool also asks Docker for the containers of its project by name, and removes its own among them.
    project_of, dv.compose_project = dv.compose_project, lambda *args, **kw: project

    def psql(sql):
        out = run(["docker", "exec", f"{project}-db", "psql", "-U", "sftp_user", "-d", "sftp_db", "-tAc", sql],
                  timeout=60)
        assert out.returncode == 0, f"psql failed: {out.stderr[:300]}"
        return out.stdout.strip()

    def healthy(timeout=300):
        deadline = time.time() + timeout
        while time.time() < deadline:
            out = run(["docker", "inspect", f"{project}-api", "--format", "{{.State.Health.Status}}"], timeout=30)
            if out.stdout.strip() == "healthy":
                return True
            time.sleep(4)
        return False

    def started_at():
        return {name: run(["docker", "inspect", f"{project}-{name}", "--format", "{{.State.StartedAt}}"],
                          timeout=30).stdout.strip() for name in ("db", "redis", "api", "sftp")}

    def verifies_against(authority):
        """Whether the database and the cache present certificates that verify against ``authority`` alone."""
        said = {}
        for service in ("db", "redis"):
            put = run(["docker", "exec", "-i", f"{project}-{service}", "sh", "-c", "cat > /tmp/one-ca.pem"],
                      input=authority, timeout=60)
            assert put.returncode == 0, put.stderr[-300:]
        password = read_env()["VAULT_DB_PASSWORD"]
        out = run(["docker", "exec", f"{project}-db", "env", f"PGPASSWORD={password}", "psql", "-tAc", "select 1",
                   "host=vault-db user=sftp_user dbname=sftp_db sslmode=verify-full sslrootcert=/tmp/one-ca.pem"],
                  timeout=60)
        said["db"] = out.returncode == 0 and out.stdout.strip() == "1"
        out = run(["docker", "exec", f"{project}-redis", "sh", "-c",
                   'REDISCLI_AUTH="$REDIS_PASSWORD" /usr/local/bin/redis-cli --tls --cacert /tmp/one-ca.pem '
                   '-h vault-redis -p 6379 ping 2>&1'], timeout=60)
        said["redis"] = "PONG" in out.stdout
        return said

    def read_env():
        with open(os.path.join(root, ".env"), encoding="utf-8") as handle:
            return dv.parse_env(handle.read())

    def look(what):
        """What is true of the deployment now, from outside the tool."""
        mark = os.path.join(root, "tls", dv.SWITCH_MARK)
        return {
            "what": what,
            "env": read_env(),
            "marker": os.path.exists(mark),
            "healthy": healthy(timeout=120),
            "ssl": psql("show ssl"),
            "connections": psql("select coalesce(string_agg(distinct s.ssl::text || '|' || coalesce(s.version, ''), "
                                "','), '') from pg_stat_ssl s join pg_stat_activity a using (pid) "
                                "where a.client_addr is not null and a.usename = 'sftp_user'"),
            "data": psql("select note from tls_marker") + "|" + psql("select count(*) from users"),
        }

    volumes = stack_volumes(compose)
    refuse_volumes_in_use(volumes, project)
    seen = {"root": root, "project": project}
    try:
        # As an operator who runs Compose by hand: Docker makes the tls folders the files mount, owned by root.
        started = compose("up", "-d")
        if started.returncode != 0 or not healthy():
            if host_cannot_take_a_stack(started):
                pytest.skip(f"this host cannot take another stack right now: {(started.stderr or '')[-300:]}")
            logs = compose("logs", "--no-color", "--tail", "60", timeout=120).stdout or ""
            pytest.fail(f"the deployment did not come up: {(started.stderr or '')[-400:]}\n{logs[-3000:]}")
        psql(f"create table tls_marker (note text); insert into tls_marker values ('{MARKER}')")
        seen["before"] = look("before")
        seen["owner_before"] = os.stat(os.path.join(root, "tls", "db")).st_uid

        # What update runs once 0.40.0 reports healthy.
        seen["turn_on"] = _say(tool, lambda t: t._turn_internal_tls_on(automatic=True))
        seen["owner_after"] = {name: os.stat(os.path.join(root, "tls", name)).st_uid
                               for name in ("", "ca", "db", "redis")}
        seen["on"] = look("on")
        if seen["on"]["env"].get("INTERNAL_TLS") != "on":
            yield seen
            return

        seen["status"] = _say(tool, lambda t: t.tls(types.SimpleNamespace(tls_action="status")))

        with open(os.path.join(root, "tls", "ca", "ca.pem"), encoding="ascii") as handle:
            first_authority = handle.read()
        old_server = os.path.join(root, "old-db-server")
        os.makedirs(old_server, mode=0o700)
        for name in ("server.pem", "server-key.pem"):
            shutil.copy(os.path.join(root, "tls", "db", name), os.path.join(old_server, name))
        ca_file = os.path.join(root, "tls", "ca", "ca.pem")
        seen["old_server_refused_before"] = _refused_by(ca_file, os.path.join(old_server, "server.pem"),
                                                        os.path.join(old_server, "server-key.pem"))
        started_before = started_at()
        seen["renew"] = _say(tool, lambda t: t.tls(types.SimpleNamespace(tls_action="renew")))
        with open(os.path.join(root, "tls", "ca", "ca.pem"), encoding="ascii") as handle:
            bundle = handle.read()
        new_authority = bundle.split("-----END CERTIFICATE-----\n", 1)[0] + "-----END CERTIFICATE-----\n"
        seen["bundle"] = {"count": bundle.count("BEGIN CERTIFICATE"), "old_in_it": first_authority in bundle,
                          "changed": bundle != first_authority}
        # A server holding a key of the replaced authority (the reason to renew) is refused by what the vault trusts.
        seen["old_server_refused"] = _refused_by(ca_file, os.path.join(old_server, "server.pem"),
                                                 os.path.join(old_server, "server-key.pem"))
        seen["restarted"] = {name: started_before[name] != after for name, after in started_at().items()}
        seen["renewed"] = look("renewed")
        # The servers present certificates of the new authority: each verifies against it alone.
        seen["new_only"] = verifies_against(new_authority)
        seen["old_only"] = verifies_against(first_authority)

        seen["off"] = _say(tool, lambda t: t.tls(types.SimpleNamespace(tls_action="off")))
        seen["is_off"] = look("off")

        # A turn-on the vault cannot prove: the file it trusts holds another authority, so it cannot verify the
        # database's certificate. INTERNAL_TLS must be put back and the deployment started again without it.
        from app.core import internal_tls
        other, _key = internal_tls.make_authority()
        foreign = internal_tls._cert_pem(other)
        real_maker = dv.run_tls_maker

        def sabotaged(image_, tls_dir, *a, **kw):
            answer = real_maker(image_, tls_dir, *a, **kw)
            with open(os.path.join(tls_dir, "ca", "ca.pem"), "wb") as handle:
                handle.write(foreign)
            return answer

        dv.run_tls_maker = sabotaged
        try:
            seen["failed_on"] = _say(tool, lambda t: t._turn_internal_tls_on())
        finally:
            dv.run_tls_maker = real_maker
        seen["put_back"] = look("put back")

        # A switch that stopped after the recreate (the marker is there, INTERNAL_TLS=on, the stack runs with it):
        # tls on finishes it. The certificates first, as the switch makes them (the authority the sabotage left in
        # ca/ca.pem does not match the key, so they are all made again).
        tool._set_env_key(os.path.join(root, ".env"), "INTERNAL_TLS", "on")
        seen["remade"] = tool._ensure_internal_tls()
        dv.replace_file_durably(os.path.join(root, "tls", dv.SWITCH_MARK), json.dumps({"previous": "off"}) + "\n")
        again = compose("up", "-d", "--force-recreate")
        seen["interrupted_up"] = again.returncode == 0 and healthy()
        seen["finished"] = _say(tool, lambda t: t.tls(types.SimpleNamespace(tls_action="on")))
        seen["finished_look"] = look("finished")
        yield seen
    finally:
        dv.subprocess = saved
        dv.compose_project = project_of
        for function, given in defaults:
            function.__defaults__ = given
        left = tear_down(compose, volumes, project)
        assert not left, f"the deployment left these behind: {left}"


def test_update_s_turn_on_encrypts_and_keeps_the_data(walk):
    before, on = walk["before"], walk["on"]
    result, said = walk["turn_on"]
    assert result == "on", said[-2000:]
    assert "Encrypted:" in said and "random REDIS_PASSWORD" in said, said[-2000:]
    assert before["ssl"] == "off" and before["env"].get("INTERNAL_TLS") is None
    assert on["env"]["INTERNAL_TLS"] == "on" and len(on["env"]["REDIS_PASSWORD"]) == 48
    unchanged = {k: v for k, v in on["env"].items() if k not in ("INTERNAL_TLS", "REDIS_PASSWORD")}
    assert unchanged == {k: v for k, v in before["env"].items() if k != "REDIS_PASSWORD"}
    assert on["healthy"] and not on["marker"]
    assert on["ssl"] == "on" and on["connections"] == "true|TLSv1.3", on["connections"]
    assert on["data"] == before["data"] and on["data"].startswith(MARKER + "|")


def test_tls_folders_docker_made_as_root_are_given_back(walk):
    assert walk["owner_before"] == 0, "Docker did not make tls/db as root here: nothing was tested"
    assert set(walk["owner_after"].values()) == {os.getuid()}, walk["owner_after"]


def test_status_says_what_the_database_and_the_cache_answer(walk):
    result, said = walk["status"]
    assert "encrypted (INTERNAL_TLS=on)" in said, said
    assert "cache: answers over TLS, does not answer in plain text" in said, said
    counted = [line.split() for line in said.splitlines() if line.strip().startswith("database: ")]
    # "database: N of the vault's M connections over TLS"
    assert len(counted) == 1 and counted[0][2:4] == ["of", "the"], said
    assert int(counted[0][1]) == int(counted[0][5]) > 0, said


def test_renew_and_a_healthy_restart_end_the_authority_it_replaced(walk):
    result, said = walk["renew"]
    assert result is None, said[-2000:]
    assert walk["bundle"] == {"count": 1, "old_in_it": False, "changed": True}, walk["bundle"]
    assert walk["old_server_refused_before"] is False and walk["old_server_refused"] is True
    assert "no longer trusted" in said
    assert walk["restarted"] == {"db": True, "redis": True, "api": True, "sftp": True}, walk["restarted"]
    assert walk["new_only"] == {"db": True, "redis": True} and walk["old_only"] == {"db": False, "redis": False}
    renewed = walk["renewed"]
    assert renewed["healthy"] and renewed["connections"] == "true|TLSv1.3", renewed
    assert renewed["data"] == walk["before"]["data"]


def test_off_turns_it_off_and_keeps_the_password(walk):
    off = walk["is_off"]
    assert off["env"]["INTERNAL_TLS"] == "off" and off["env"]["REDIS_PASSWORD"] == walk["on"]["env"]["REDIS_PASSWORD"]
    assert off["healthy"] and off["ssl"] == "off" and off["data"] == walk["before"]["data"]


def test_a_turn_on_the_vault_cannot_prove_is_put_back(walk):
    result, said = walk["failed_on"]
    assert result == "back", said[-2000:]
    assert "Not turned on:" in said and "The deployment is up again, unencrypted" in said, said[-2000:]
    back = walk["put_back"]
    assert back["env"]["INTERNAL_TLS"] == "off" and not back["marker"], back
    assert back["healthy"] and back["ssl"] == "off", back
    assert back["data"] == walk["before"]["data"]


def test_tls_on_finishes_a_switch_that_stopped_after_the_recreate(walk):
    assert walk["remade"] and walk["interrupted_up"]
    result, said = walk["finished"]
    assert result is None and "Encrypted:" in said, said[-2000:]
    done = walk["finished_look"]
    assert done["env"]["INTERNAL_TLS"] == "on" and not done["marker"], done
    assert done["connections"] == "true|TLSv1.3" and done["data"] == walk["before"]["data"], done
