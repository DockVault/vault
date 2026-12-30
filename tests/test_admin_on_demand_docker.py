"""The administration on demand in a real container: what the offline tests (tests/test_admin_on_demand.py) cannot see.

One throwaway stack of the secure compose file with the file that publishes the administration's port on this host's
loopback (deploy/docker-compose.admin-on-demand.yml), the vault serving the administration on demand only
(ADMIN_SURFACE=on_demand, ADMIN_ALLOWED_NETWORKS=gateway). Each check reads the real thing: the container's sockets
(/proc), its files, its logs, its database, and answers over the network.

  * under uvicorn the administration's process listens on ADMIN_API_PORT and on no other port;
  * it serves with the web's TLS (the same certificate, the same server options), and plain HTTP where
    API_USE_HTTPS=false;
  * a stop lets a request in flight finish;
  * its serving file is there while it runs and gone after;
  * its time running out stops it, and its record says so;
  * the port published on this host's 127.0.0.1 reaches it from the stack network's gateway, which the container reads
    from /proc/net/route;
  * a request from another container on the stack's network is answered as a path that does not exist, with its
    Activity row;
  * `docker restart` while it runs closes its record: status says it does not run;
  * a temporary administrator made for a run is gone after the run's time is up, and after a close cut short (its
    process killed), the session cleanup's sweeper and the web start's each remove it, with its row;
  * with an encrypted credential store its process fails at once, in words that name the store;
  * the host command, run as the container's user under a 7 s alarm, answers before the alarm;
  * the host's making of a temporary administrator, run in a container of its own with a small server's limits (one
    vCPU, 1 GB), answers within the 14 s a managing operator's tooling waits for it, five times in a row; the worst
    time is reported.

Run against a candidate image: ADMIN_ON_DEMAND_IMAGE names it (else the image of VAULT_API_CONTAINER). Owns its stack
end to end, with the isolation of tests/_throwaway_stack.py: its own compose project, volume prefix, container names
and ports, an explicit environment, and teardown in `finally` that removes only its own containers, network and
volumes by name, then fails the run if any of them is still there.
"""

from __future__ import annotations

import base64
import datetime
import http.client
import io
import ipaddress
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_stack import (compose_environment, make_tls_folders, refuse_volumes_in_use, run,  # noqa: E402
                              stack_volumes, tear_down)
from conftest import host_cannot_take_a_stack  # noqa: E402

pytestmark = [pytest.mark.integration, pytest.mark.docker, pytest.mark.disruptive,
              pytest.mark.timeout(600, method="signal", func_only=True)]

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADMIN_API_PORT = 8001                       # where the administration listens inside the container
RUN_DIR = "/tmp/dockvault-admin"            # app/core/admin_on_demand.py RUN_DIR
APP_UID = "10001"
# How long a start may take to serve, and a stop to end the process (the launcher's graces are 15 s and 10 s).
SERVE_WITHIN = 90
OFF_WITHIN = 60
# The session cleanup passes every 300 s (app/api/api_server.py cleanup_expired_sessions), and closes a record whose
# heartbeat stopped more than 120 s before (app/core/admin_run.py STALE_SECONDS): its sweeper's work is seen within one
# pass, or two when the first came too early for the heartbeat, with a margin.
SWEPT_WITHIN = 300 + 60
STALE_AND_SWEPT_WITHIN = 120 + 300 + 60
# The administration's process switches its run's accounts off right after the commit that closed the run's record, each
# in a transaction of its own (app/core/run_admins.py switch_off_left): a moment later, not at the close itself.
SWITCHED_OFF_WITHIN = 10

# Waits, in the database, until a run's record is closed, and says what stood at that moment: the record and how many
# sessions of the administration were not ended. One statement reads both, so both are of the same moment.
_AT_THE_CLOSE = """DO $$ DECLARE seen text; ends timestamptz := clock_timestamp() + interval '%d seconds'; BEGIN
  WHILE clock_timestamp() < ends LOOP
    SELECT json_build_object('record', value::json, 'sessions', (SELECT count(*) FROM active_sessions
                                                                 WHERE surface = 'admin' AND NOT revoked))
      INTO seen FROM system_settings
      WHERE key = 'admin_surface_run' AND value::jsonb ->> 'closed_at' IS NOT NULL;
    IF seen IS NOT NULL THEN RAISE NOTICE 'closed: %%', seen; RETURN; END IF;
    PERFORM pg_sleep(0.001);
  END LOOP;
END $$"""


def _candidate_image():
    image = os.environ.get("ADMIN_ON_DEMAND_IMAGE")
    if image:
        return image
    api = os.environ.get("VAULT_API_CONTAINER")
    if not api:
        pytest.skip("neither ADMIN_ON_DEMAND_IMAGE nor VAULT_API_CONTAINER is set; no candidate image")
    out = run(["docker", "inspect", api, "--format", "{{.Config.Image}}"])
    if out.returncode != 0 or not out.stdout.strip():
        pytest.skip(f"cannot inspect {api}")
    return out.stdout.strip()


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _write_certificate(directory):
    """A certificate for 127.0.0.1 and localhost and its key, readable by the container's user (a throwaway's)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    os.makedirs(directory, exist_ok=True)
    os.chmod(directory, 0o755)
    cert_path, key_path = os.path.join(directory, "cert.pem"), os.path.join(directory, "key.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    os.chmod(cert_path, 0o644)
    os.chmod(key_path, 0o644)
    return cert_path, cert.public_bytes(serialization.Encoding.DER)


# A script run in the container as its user: the ports each process run as `python -m <the first argument>`
# listens on (TCP, IPv4 and IPv6), from its sockets in /proc. Prints {"pids": [...], "ports": [...]}.
_LISTENING = r"""
import json, os, sys
want = sys.argv[1].encode()
pids, inodes = [], set()
for pid in os.listdir('/proc'):
    if not pid.isdigit():
        continue
    try:
        with open(f'/proc/{pid}/cmdline', 'rb') as f:
            words = f.read().split(b'\0')
    except OSError:
        continue
    if int(pid) == os.getpid() or words[1:3] != [b'-m', want]:
        continue
    pids.append(int(pid))
    for fd in os.listdir(f'/proc/{pid}/fd'):
        try:
            target = os.readlink(f'/proc/{pid}/fd/{fd}')
        except OSError:
            continue
        if target.startswith('socket:['):
            inodes.add(target[8:-1])
ports = set()
for table in ('tcp', 'tcp6'):
    try:
        lines = open(f'/proc/net/{table}').read().splitlines()[1:]
    except OSError:
        continue
    for line in lines:
        cols = line.split()
        if cols[3] == '0A' and cols[9] in inodes:
            ports.add(int(cols[1].rsplit(':', 1)[1], 16))
print(json.dumps({'pids': sorted(pids), 'ports': sorted(ports)}))
"""

# Every port anything in the container listens on (TCP), from /proc/net.
_ALL_LISTENING = r"""
import json
ports = set()
for table in ('tcp', 'tcp6'):
    for line in open(f'/proc/net/{table}').read().splitlines()[1:]:
        cols = line.split()
        if cols[3] == '0A':
            ports.add(int(cols[1].rsplit(':', 1)[1], 16))
print(json.dumps(sorted(ports)))
"""

# Waits, in the container, until nothing listens on the port in the first argument (TCP), for at most the seconds in
# the second. Exits 0 once nothing does, 1 when the time is up. One process polling /proc: a fresh `docker exec` per
# look would take most of the server's graceful-shutdown time.
_UNTIL_NOT_LISTENING = r"""
import sys, time
port, ends = int(sys.argv[1]), time.monotonic() + float(sys.argv[2])
def listening():
    for table in ('tcp', 'tcp6'):
        for line in open(f'/proc/net/{table}').read().splitlines()[1:]:
            cols = line.split()
            if cols[3] == '0A' and int(cols[1].rsplit(':', 1)[1], 16) == port:
                return True
    return False
while listening():
    if time.monotonic() > ends:
        sys.exit(1)
    time.sleep(0.02)
"""

# Ends, in the container, every process whose environment names the run directory in the first argument.
_KILL_BY_RUN_DIR = r"""
import os, signal, sys
want = ('VAULT_ADMIN_RUN_DIR=' + sys.argv[1]).encode()
for pid in os.listdir('/proc'):
    if not pid.isdigit() or int(pid) == os.getpid():
        continue
    try:
        with open(f'/proc/{pid}/environ', 'rb') as f:
            if want in f.read().split(b'\0'):
                os.kill(int(pid), signal.SIGKILL)
    except OSError:
        pass
"""

# The container's default gateway(s), read from /proc/net/route as the kernel keeps it.
_ROUTE_GATEWAYS = r"""
import json, socket, struct
found = []
for line in open('/proc/net/route').read().splitlines()[1:]:
    cols = line.split()
    if cols[1] == '00000000' and int(cols[3], 16) & 2:
        found.append(socket.inet_ntoa(struct.pack('<L', int(cols[2], 16))))
print(json.dumps(found))
"""

# Run from another container on the stack's network: the administration's route and a path that does not exist, each
# asked of the vault's administration port, and this container's own address there.
_PROBE = r"""
import json, socket, ssl, sys, http.client
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect((host, port))
mine = s.getsockname()[0]
s.close()
ctx = ssl._create_unverified_context()
out = {'address': mine}
for name, path in (('admin', '/users'), ('missing', '/no-such-path-at-all')):
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=20)
    conn.request('GET', path)
    r = conn.getresponse()
    out[name] = [r.status, r.read().decode('utf-8', 'replace')]
    conn.close()
print(json.dumps(out))
"""


class Stack:
    """The throwaway stack: its .env, its override, and the steps the checks take on it."""

    def __init__(self, workdir, project, candidate):
        self.workdir, self.project, self.candidate = workdir, project, candidate
        self.web_port, self.admin_port, self.sftp_port = _free_port(), _free_port(), _free_port()
        self.vault, self.db = f"{project}-vault", f"{project}-db"
        self.network = f"{project}_vault-network"
        self.admin_password = secrets.token_hex(16)
        self.cert_path, self.cert_der = _write_certificate(os.path.join(workdir, "certs"))
        self.plain = False
        self.env = {
            "COMPOSE_PROFILES": "combined",
            "DOCKVAULT_IMAGE": candidate,
            "VAULT_DB_PASSWORD": secrets.token_hex(16),
            "ENCRYPTION_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
            "JWT_SECRET_KEY": secrets.token_hex(32),
            "ADMIN_USERNAME": "admin",
            "ADMIN_EMAIL": "admin@example.com",
            "ADMIN_PASSWORD": self.admin_password,
            "VAULT_VOLUME_PREFIX": project,
            "DEPLOYMENT_ID": project,
            "WEB_BIND": "127.0.0.1",
            "WEB_HOST_PORT": str(self.web_port),
            "SFTP_HOST_PORT": str(self.sftp_port),
            "ADMIN_SURFACE": "on_demand",
            "ADMIN_ALLOWED_NETWORKS": "gateway",
            "ADMIN_API_PORT": str(ADMIN_API_PORT),
            "ADMIN_HOST_PORT": str(self.admin_port),
            "RATE_LIMIT_LOGIN_ATTEMPTS": "2000",
            "RATE_LIMIT_API_AUTH": "2000",
            "RATE_LIMIT_API_DEFAULT": "5000",
        }
        with io.open(os.path.join(workdir, ".env"), "w", newline="\n") as f:
            f.write("".join(f"{k}={v}\n" for k, v in self.env.items()))
        self.override()

    # --- the stack ---------------------------------------------------------------------------------

    def override(self):
        plain = "    environment:\n      API_USE_HTTPS: \"false\"\n" if self.plain else ""
        with io.open(os.path.join(self.workdir, "ondemand.override.yml"), "w", newline="\n") as f:
            f.write("services:\n"
                    f"  vault-db:\n    container_name: {self.project}-db\n    restart: \"no\"\n"
                    "    healthcheck:\n      start_period: 45s\n      retries: 12\n"
                    f"  vault-redis:\n    container_name: {self.project}-redis\n    restart: \"no\"\n"
                    f"  vault:\n    container_name: {self.vault}\n"
                    f"    image: {self.candidate}\n    build: !reset null\n    restart: \"no\"\n" + plain)

    def compose(self, *args, timeout=600):
        command = ["docker", "compose", "-p", self.project, "--profile", "combined",
                   "--env-file", os.path.join(self.workdir, ".env"),
                   "-f", os.path.join(self.workdir, "deploy", "docker-compose.secure.yml"),
                   "-f", os.path.join(self.workdir, "deploy", "docker-compose.admin-on-demand.yml"),
                   "-f", os.path.join(self.workdir, "ondemand.override.yml")]
        return run(command + list(args), cwd=self.workdir, timeout=timeout)

    def docker(self, *args, timeout=120):
        return run(["docker", *args], timeout=timeout)

    def logs(self):
        out = self.docker("logs", self.vault)
        return (out.stdout or "") + (out.stderr or "")

    def running(self):
        out = self.docker("inspect", self.vault, "--format", "{{.State.Running}}")
        return out.returncode == 0 and out.stdout.strip() == "true"

    def wait_serving(self, where, timeout=360):
        began = time.monotonic()
        while time.monotonic() < began + timeout:
            status, body = self.ask(self.web_port, "GET", "/health")
            if status == 200 and json.loads(body).get("database") == "connected":
                return json.loads(body)
            if time.monotonic() > began + 20 and not self.running():
                pytest.fail(f"{where}: the vault stopped:\n{self.logs()[-3000:]}")
            time.sleep(3)
        pytest.fail(f"{where}: the vault never answered /health:\n{self.logs()[-3000:]}")

    # --- what it answers ----------------------------------------------------------------------------

    def context(self):
        return ssl.create_default_context(cafile=self.cert_path)

    def connection(self, port, timeout=20):
        if self.plain:
            return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        return http.client.HTTPSConnection("127.0.0.1", port, context=self.context(), timeout=timeout)

    def ask(self, port, method, path, body=None, token=None, timeout=20, extra=None):
        """(status, body) of one request to 127.0.0.1:``port``; (None, why) when nothing answers there."""
        headers = {"Content-Type": "application/json", **(extra or {})}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            conn = self.connection(port, timeout)
            conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
            r = conn.getresponse()
            answer = (r.status, r.read().decode("utf-8", "replace"))
            conn.close()
            return answer
        except (OSError, http.client.HTTPException) as exc:
            return None, repr(exc)

    def sign_in(self, port, extra=None):
        """A token for the first administrator at the administration's ``port``. The password alone signs no one in
        there: the sign-in is held, with no token, for the set-up of an authenticator app (the administrator holds
        none on this stack), which finishes it, as the page does. Every request carries ``extra``."""
        from _sf_helpers import totp
        status, body = self.ask(port, "POST", "/auth/login", {"username": "admin", "password": self.admin_password},
                                extra=extra)
        assert status == 200, (status, body)
        held = json.loads(body)
        assert held["access_token"] is None and held["second_factor_required"] is True, held
        assert held["enrollment_required"] is True and held["enrollment_methods"] == ["totp"], held
        pending = held["pre_auth_token"]
        status, body = self.ask(port, "POST", "/users/me/second-factor/totp/enroll",
                                {"current_password": self.admin_password}, token=pending, extra=extra)
        assert status == 200, (status, body)
        status, body = self.ask(port, "POST", "/users/me/second-factor/totp/confirm",
                                {"code": totp(json.loads(body)["secret"])}, token=pending, extra=extra)
        assert status == 200, (status, body)
        status, body = self.ask(port, "POST", "/users/me/second-factor/recovery/acknowledge", token=pending,
                                extra=extra)
        assert status == 200, (status, body)
        return json.loads(body)["access_token"]

    # --- inside the container -----------------------------------------------------------------------

    def inside(self, *args, user=None, timeout=120, env=None):
        command = ["docker", "exec"] + (["-u", user] if user else [])
        for name, value in (env or {}).items():
            command += ["-e", f"{name}={value}"]
        return run(command + [self.vault, *args], timeout=timeout)

    def python(self, script, *args, user=APP_UID):
        out = self.inside("python", "-c", script, *args, user=user)
        assert out.returncode == 0, f"the script failed in the container: {out.stderr[-600:]}"
        return json.loads(out.stdout.strip().splitlines()[-1])

    def host(self, *args, user=None):
        """The host command in the vault, as an operator runs it: (its answer, the last JSON line; its exit status)."""
        out = self.inside("python", "-m", "app.core.host_operator", *args, user=user, timeout=180)
        lines = [line for line in (out.stdout or "").splitlines() if line.strip().startswith("{")]
        assert lines, f"host {' '.join(args)} answered nothing: {out.stdout[-400:]} {out.stderr[-400:]}"
        return json.loads(lines[-1]), out.returncode

    def psql(self, sql):
        out = run(["docker", "exec", self.db, "psql", "-U", "sftp_user", "-d", "sftp_db", "-tA", "-c", sql],
                  timeout=60)
        assert out.returncode == 0, f"psql failed: {out.stderr[:300]}"
        return out.stdout.strip()

    def record(self):
        """The latest run's record (system_settings admin_surface_run), or None."""
        value = self.psql("SELECT value FROM system_settings WHERE key = 'admin_surface_run'")
        return json.loads(value) if value else None

    def at_the_close(self, timeout):
        """What stood at the moment the open run's record was closed: {"record": ..., "sessions": how many}."""
        out = run(["docker", "exec", self.db, "psql", "-U", "sftp_user", "-d", "sftp_db", "-c",
                   _AT_THE_CLOSE % timeout], timeout=timeout + 60)
        assert out.returncode == 0, f"psql failed: {out.stderr[:300]}"
        said = [line.partition("closed: ")[2] for line in out.stderr.splitlines() if "closed: " in line]
        assert said, f"the record was not closed within {timeout}s:\n{self.logs()[-3000:]}"
        return json.loads(said[0])

    def sign_in_as_it_was(self, username):
        """A session of ``username`` at the administration, as a sign-in there leaves it in the database."""
        self.psql("INSERT INTO active_sessions (id, session_token, user_id, ip_address, started_at, last_activity, "
                  "expires_at, is_active, revoked, channel, surface) SELECT gen_random_uuid(), "
                  "'stands-' || gen_random_uuid(), id, '192.0.2.7', now() AT TIME ZONE 'utc', "
                  "now() AT TIME ZONE 'utc', now() AT TIME ZONE 'utc' + interval '1 hour', true, false, 'web', 'admin' "
                  f"FROM users WHERE username = '{username}'")
        return int(self.psql("SELECT count(*) FROM active_sessions WHERE surface = 'admin' AND NOT revoked"))

    def rows(self, action):
        """Activity's rows of ``action``, oldest first: [{"ip": ..., "details": ...}]."""
        out = self.psql("SELECT json_build_object('ip', ip_address, 'details', details) FROM audit_logs "
                        f"WHERE action = '{action}' ORDER BY id")
        return [json.loads(line) for line in out.splitlines() if line.strip()]

    def admin_ports(self):
        return self.python(_LISTENING, "app.api.admin_server")

    def listening(self):
        return self.python(_ALL_LISTENING)

    def serving_file(self):
        """The serving file's content as the container's user reads it, or None when there is none."""
        out = self.inside("cat", f"{RUN_DIR}/serving.json", user=APP_UID, timeout=30)
        return json.loads(out.stdout) if out.returncode == 0 else None

    # --- the administration -------------------------------------------------------------------------

    def start(self, minutes=10):
        answer, code = self.host("admin-surface", "start", "--minutes", str(minutes))
        assert code == 0 and answer.get("ok") and answer.get("port") == ADMIN_API_PORT, answer
        deadline = time.monotonic() + SERVE_WITHIN
        while time.monotonic() < deadline:
            status, _ = self.ask(self.admin_port, "GET", "/health", timeout=5)
            if status == 200:
                return answer
            time.sleep(1)
        pytest.fail(f"the administration never answered on 127.0.0.1:{self.admin_port}:\n{self.logs()[-3000:]}")

    def wait_off(self, timeout=OFF_WITHIN):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            answer, code = self.host("admin-surface", "status")
            if code == 0 and not answer.get("running") and not answer.get("starting") and not answer.get("stopping"):
                return answer
            time.sleep(1)
        pytest.fail(f"the administration did not stop within {timeout}s:\n{self.logs()[-3000:]}")

    def until(self, what, read, timeout=30):
        """``read()``'s first true answer within ``timeout`` seconds; fails the test with ``what`` otherwise."""
        deadline = time.monotonic() + timeout
        while True:
            found = read()
            if found:
                return found
            if time.monotonic() > deadline:
                pytest.fail(f"{what} within {timeout}s; the last answer: {found!r}")
            time.sleep(0.5)

    def stop(self):
        answer, code = self.host("admin-surface", "stop")
        assert code == 0 and answer.get("ok"), answer
        return self.wait_off()


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    yield from _boot(tmp_path_factory)


@pytest.fixture(scope="module")
def _live_container_health(stack):
    """The live guard of conftest asks this test's own stack, not one at VAULT_BASE_URL."""
    return stack.wait_serving("the live guard")


@pytest.fixture
def off(stack):
    """Each check starts and ends with the administration off."""
    stack.wait_off()
    yield stack
    answer, code = stack.host("admin-surface", "status")
    if code == 0 and (answer.get("running") or answer.get("starting")):
        stack.stop()


def _remove_workdir(workdir):
    """Remove the stack's work directory, which holds its secrets (.env, the TLS key). Returns why it could not be,
    or None."""
    failed = []
    if sys.version_info >= (3, 12):
        shutil.rmtree(workdir, onexc=lambda _f, path, exc: failed.append(f"{path}: {exc!r}"))
    else:
        shutil.rmtree(workdir, onerror=lambda _f, path, exc: failed.append(f"{path}: {exc[1]!r}"))
    return "; ".join(failed) or None


def _boot(tmp_path_factory):
    candidate = _candidate_image()
    project = f"odk{uuid.uuid4().hex[:8]}"
    workdir = str(tmp_path_factory.mktemp(project))     # outside the repository: it holds the stack's secrets
    try:
        shutil.copytree(os.path.join(REPO, "deploy"), os.path.join(workdir, "deploy"))
        make_tls_folders(workdir)
        state = Stack(workdir, project, candidate)
        volumes = stack_volumes(state.compose)
        # Refused when one of its volumes exists already: nothing was made then, and nothing is removed.
        refuse_volumes_in_use(volumes, project)
    except BaseException:
        _remove_workdir(workdir)
        raise
    left = []
    try:
        up = state.compose("up", "-d")
        if up.returncode != 0:
            if host_cannot_take_a_stack(up):
                pytest.skip(f"this host cannot take another stack right now: {(up.stderr or '')[-300:]}")
            pytest.fail(f"the stack did not come up: {(up.stderr or '')[-1500:]}")
        state.wait_serving("the first start")
        yield state
    finally:
        left = _tear_down(state, volumes)
        if left:
            print(f"on-demand stack teardown: left behind {left}; the stack's work directory, with its secrets, "
                  f"is kept at {workdir} until they are removed")
        else:
            problem = _remove_workdir(workdir)
            if problem:
                left = [f"the work directory {workdir}, with the stack's secrets ({problem})"]
        # A leftover fails the run, whatever ended it: a skip or a failure of the start too (this replaces it).
        if left:
            pytest.fail(f"the test left these behind: {left}", pytrace=False)


def _tear_down(state, volumes):
    """tear_down (tests/_throwaway_stack.py), then the stack's containers (the probe's too), its network and its
    volumes again by name, each step run whatever the one before it did; then what is still there of the project,
    which the caller reports. Never raises."""
    project = state.project
    names = [f"{project}-vault", f"{project}-db", f"{project}-redis", f"{project}-probe", f"{project}-small"]
    # First the containers by name with their anonymous volumes (-v never reaches a named one), then compose's own
    # teardown, then each by name again.
    steps = [lambda: run(["docker", "rm", "-f", "-v", *names], timeout=120),
             lambda: tear_down(state.compose, volumes, project),
             lambda: run(["docker", "rm", "-f", "-v", *names], timeout=120),
             lambda: run(["docker", "network", "rm", state.network], timeout=60)]
    steps += [lambda n=n: run(["docker", "volume", "rm", n], timeout=60) for n in volumes]
    for step in steps:
        try:
            step()
        except BaseException as exc:  # noqa: BLE001 -- every step runs; what is left is reported below
            print(f"on-demand stack teardown: a step failed: {exc!r}")
    left = []
    label = f"label=com.docker.compose.project={project}"
    for kind in (["ps", "-a"], ["volume", "ls"], ["network", "ls"]):
        try:
            out = run(["docker", *kind, "-q", "--filter", label], timeout=60)
            left += [f"{kind[0]} {name}" for name in out.stdout.split()]
        except BaseException as exc:  # noqa: BLE001
            left.append(f"{kind[0]}: not checked ({exc!r})")
    found = [("container", name) for name in names] + [("volume", name) for name in volumes]
    for kind, name in found + [("network", state.network)]:
        try:
            if run(["docker", kind, "inspect", name], timeout=60).returncode == 0:
                left.append(f"{kind} {name}")
        except BaseException as exc:  # noqa: BLE001
            left.append(f"{kind} {name}: not checked ({exc!r})")
    return sorted(set(left))


# --- the checks ----------------------------------------------------------------------------------------


def test_under_uvicorn_its_process_listens_on_the_administrations_port_and_no_other(off):
    stack = off
    assert ADMIN_API_PORT not in stack.listening(), "something listened on the administration's port while it was off"
    stack.start()
    found = stack.admin_ports()
    assert len(found["pids"]) == 1, found
    assert found["ports"] == [ADMIN_API_PORT], found
    published = stack.docker("port", stack.vault, f"{ADMIN_API_PORT}/tcp")
    assert published.stdout.split() == [f"127.0.0.1:{stack.admin_port}"], published.stdout
    stack.stop()
    assert stack.admin_ports() == {"pids": [], "ports": []}
    assert ADMIN_API_PORT not in stack.listening()


def _handshake(port, cafile):
    """The certificate (DER) and the protocol 127.0.0.1:``port`` negotiates with a client that trusts ``cafile``."""
    ctx = ssl.create_default_context(cafile=cafile)
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
            return tls.getpeercert(binary_form=True), tls.version()


def _plain_answer(port):
    """What a plain-HTTP request to 127.0.0.1:``port`` reads back (b"" when the connection is closed on it)."""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        raw.sendall(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        data = b""
        try:
            while True:
                chunk = raw.recv(4096)
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass
        return data


def test_it_serves_with_the_webs_tls(off):
    stack = off
    stack.start()
    web = _handshake(stack.web_port, stack.cert_path)
    admin = _handshake(stack.admin_port, stack.cert_path)
    assert admin == web and admin[0] == stack.cert_der, (web[1], admin[1])
    # The same server options: neither says what server it is.
    for port in (stack.web_port, stack.admin_port):
        conn = stack.connection(port)
        conn.request("GET", "/health")
        r = conn.getresponse()
        r.read()
        assert r.status == 200 and r.getheader("server") is None, (port, r.getheaders())
        conn.close()
    assert not _plain_answer(stack.admin_port).startswith(b"HTTP/"), "it answered plain HTTP beside TLS"
    stack.stop()


def test_a_stop_lets_a_request_in_flight_finish(off):
    stack = off
    stack.start()
    body = json.dumps({"username": "admin", "password": stack.admin_password}).encode()
    raw = socket.create_connection(("127.0.0.1", stack.admin_port), timeout=30)
    tls = stack.context().wrap_socket(raw, server_hostname="127.0.0.1")
    stopper, out, err = None, b"", b""
    try:
        # The request's head and all but the last bytes of its body: the server holds it, waiting for the rest.
        tls.sendall(b"POST /auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                    b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body[:-4])
        time.sleep(1)
        # The stop, as an operator asks it, while the request is held; the server has up to its graceful-shutdown
        # time (5 s) to finish it, so the rest of the request goes as soon as the server has begun to stop.
        stopper = subprocess.Popen(["docker", "exec", stack.vault, "python", "-m", "app.core.host_operator",
                                    "admin-surface", "stop"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=compose_environment())
        # It has begun to stop: nothing in the container listens on the administration's port any more.
        gone = stack.inside("python", "-c", _UNTIL_NOT_LISTENING, str(ADMIN_API_PORT), "20", user=APP_UID, timeout=60)
        assert gone.returncode == 0, f"the administration never began to stop: {gone.stdout} {gone.stderr[-300:]}"
        tls.sendall(body[-4:])
        reply = b""
        while True:
            chunk = tls.recv(65536)
            if not chunk:
                break
            reply += chunk
    finally:
        tls.close()
        if stopper is not None:
            try:
                out, err = stopper.communicate(timeout=120)
            except BaseException:
                stopper.kill()
                stopper.communicate()
                raise
    head, _, rest = reply.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200"), reply[:300]
    # The sign-in's answer, held for its second step: the password alone signs no one in there.
    assert b'"second_factor_required":true' in rest and b'"access_token":null' in rest, rest[:300]
    said = [line for line in out.decode("utf-8", "replace").splitlines() if line.startswith("{")]
    assert stopper.returncode == 0 and said and json.loads(said[-1]).get("ok") is True, (out[-300:], err[-300:])
    stack.wait_off()
    record = stack.record()
    assert record["closed_at"] and record["reason"] == "stopped", record


def test_its_serving_file_is_there_while_it_runs_and_gone_after(off):
    stack = off
    assert stack.serving_file() is None
    stack.start()
    serving = stack.until("no serving file", stack.serving_file)
    record = stack.record()
    assert serving is not None and record is not None and not record["closed_at"], (serving, record)
    # It names the run the record holds open, and the process that serves it.
    assert serving["run"] == record["run"] and [serving["pid"]] == stack.admin_ports()["pids"], (serving, record)
    stack.stop()
    stack.until("the serving file stayed after the stop", lambda: stack.serving_file() is None, timeout=10)


def test_its_time_running_out_stops_it(off):
    stack = off
    started = stack.start(minutes=1)
    run_id = stack.record()["run"]
    ends = datetime.datetime.strptime(started["until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    assert 30 < (ends - datetime.datetime.now(datetime.timezone.utc)).total_seconds() <= 61, started
    stack.wait_off(timeout=60 + OFF_WITHIN)
    record = stack.until("the record was not closed", lambda: (lambda r: r if r and r["closed_at"] else None)(
        stack.record()), timeout=OFF_WITHIN)
    assert record["run"] == run_id and record["reason"] == "time_up", record
    # Its process is gone, and the launcher has taken its serving file away.
    stack.until("the administration's process was still there", lambda: stack.admin_ports()["pids"] == [],
                timeout=OFF_WITHIN)
    stack.until("the serving file stayed", lambda: stack.serving_file() is None, timeout=OFF_WITHIN)
    assert ADMIN_API_PORT not in stack.listening()
    ended = [row["details"] for row in stack.rows("admin_surface_ended") if row["details"].get("run_id") == run_id]
    assert ended and ended[-1]["reason"] == "time_up", ended
    assert stack.ask(stack.admin_port, "GET", "/health", timeout=5)[0] is None


def test_the_published_port_reaches_it_from_the_gateway_the_container_reads_from_its_routes(off):
    stack = off
    gateways = stack.python(_ROUTE_GATEWAYS)
    network = stack.docker("network", "inspect", stack.network, "--format",
                           "{{range .IPAM.Config}}{{.Gateway}} {{end}}")
    assert network.returncode == 0 and gateways == network.stdout.split(), (gateways, network.stdout)
    stack.start()
    before = len(stack.rows("login_success"))
    token = stack.sign_in(stack.admin_port, extra={"X-Forwarded-For": "203.0.113.9"})
    status, body = stack.ask(stack.admin_port, "GET", "/users", token=token)
    assert status == 200 and isinstance(json.loads(body), list), (status, body[:300])
    # Exactly this sign-in's row, with the socket's peer: the gateway, never the header's address.
    signed_in = stack.rows("login_success")[before:]
    assert len(signed_in) == 1 and signed_in[0]["ip"] == gateways[0], signed_in
    assert not [row for row in stack.rows("admin_access_refused_outside") if row["ip"] == gateways[0]]
    stack.stop()


def test_a_request_from_another_container_on_the_network_is_refused_with_its_row(off):
    stack = off
    stack.start()
    before = len(stack.rows("admin_access_refused_outside"))
    # The project's label on purpose: a probe left by an interrupted run is then removed with the stack (compose down
    # calls it an orphan; never answer that with --remove-orphans).
    probe = stack.docker("run", "--rm", "--name", f"{stack.project}-probe",
                         "--label", f"com.docker.compose.project={stack.project}", "--network", stack.network,
                         "--entrypoint", "python", stack.candidate, "-c", _PROBE, stack.vault, str(ADMIN_API_PORT),
                         timeout=180)
    assert probe.returncode == 0, probe.stderr[-600:]
    seen = json.loads(probe.stdout.strip().splitlines()[-1])
    # Answered as a path that does not exist: the same status and the same body.
    assert seen["admin"] == seen["missing"] and seen["admin"][0] == 404, seen
    deadline = time.monotonic() + 15
    while True:
        rows = stack.rows("admin_access_refused_outside")[before:]
        if rows or time.monotonic() > deadline:
            break
        time.sleep(0.5)
    assert len(rows) == 1, rows
    assert rows[0]["ip"] == seen["address"] and rows[0]["details"]["reason"] == "network", rows
    assert rows[0]["details"]["surface"] == "admin", rows
    stack.stop()


def test_docker_restart_while_it_runs_closes_its_record(off):
    stack = off
    stack.start()
    run_id = stack.record()["run"]
    closed = "[OK] The administration on demand closed (exited)"
    before = stack.logs().count(closed)
    restarted = stack.docker("restart", stack.vault, timeout=180)
    assert restarted.returncode == 0, restarted.stderr[-400:]
    # The administration's process closed its run itself as the container stopped (SIGTERM), before the next start.
    assert stack.logs().count(closed) == before + 1, stack.logs()[-3000:]
    stack.wait_serving("after docker restart")
    answer, code = stack.host("admin-surface", "status")
    assert code == 0 and answer["running"] is False and answer["starting"] is False, answer
    record = stack.record()
    assert record["run"] == run_id and record["closed_at"] and record["reason"] == "exited", record
    ended = [row["details"] for row in stack.rows("admin_surface_ended") if row["details"].get("run_id") == run_id]
    assert ended and ended[-1]["reason"] == "exited", ended
    assert stack.serving_file() is None


def _make_account(stack):
    """A temporary administrator made for the open run by the host: (its name, its run)."""
    answer, code = stack.host("admin-account", "make")
    assert code == 0 and answer.get("ok") and answer["username"].startswith("run-admin-"), answer
    return answer["username"], answer["run_id"]


def _account(stack, name):
    """The account named ``name`` as the database holds it ({"active", "run", "role"}), or None when it is gone. The
    name is one the vault drew (run-admin- and hex), never a caller's text."""
    assert name.startswith("run-admin-") and name[len("run-admin-"):].isalnum(), name
    out = stack.psql("SELECT json_build_object('active', is_active, 'run', admin_run_id, 'role', role) FROM users "
                     f"WHERE username = '{name}'")
    return json.loads(out) if out else None


def _removed(stack, name):
    """The details of the removed rows of the account named ``name``, oldest first."""
    return [row["details"] for row in stack.rows("run_administrator_removed")
            if row["details"].get("target_username") == name]


@pytest.mark.timeout(900, method="signal", func_only=True)
def test_the_account_is_gone_after_the_timer(off):
    """The run's time runs out: no session of the administration is left at the moment its record is closed, its process
    then switches the account off, and the session cleanup's sweeper deletes it within its next pass, with its row."""
    stack = off
    stack.start(minutes=3)      # an account is made only while two minutes or more are left
    name, run_id = _make_account(stack)
    assert _account(stack, name) == {"active": True, "run": run_id, "role": "ADMIN"}
    assert stack.sign_in_as_it_was(name) == 1
    closed = stack.at_the_close(timeout=180 + OFF_WITHIN)
    assert closed["record"]["run"] == run_id and closed["record"]["reason"] == "time_up", closed
    assert closed["sessions"] == 0, closed                      # ended in the same transaction
    stack.wait_off()
    # Switched off by the administration's own process after that commit (or deleted already, when a pass came first).
    stack.until("the account was still active", timeout=SWITCHED_OFF_WITHIN, read=lambda: _account(stack, name) in (
        None, {"active": False, "run": run_id, "role": "ADMIN"}))
    stack.until("the account was still there", lambda: _account(stack, name) is None, timeout=SWEPT_WITHIN)
    assert _removed(stack, name) == [{"run_id": run_id, "target_username": name, "outcome": "deleted",
                                      "reason": "time_up", "accounts_changed": 0, "administration_changed": 0}]


@pytest.mark.timeout(900, method="signal", func_only=True)
@pytest.mark.parametrize("finisher", ["session_cleanup", "web_start"])
def test_a_close_cut_short_is_finished_by_the_sweeper(off, finisher):
    """The administration's process is killed (SIGKILL): it closes nothing and switches nothing off, so its record is
    left open and its account active. The session cleanup closes the record once its heartbeat is stale and its
    sweeper removes the account; a restart's web start closes it at once and its sweep removes the account before
    the vault serves."""
    stack = off
    stack.start()
    name, run_id = _make_account(stack)
    pids = stack.admin_ports()["pids"]
    assert pids, "the administration's process was not found"
    # As the container's user, whose process it is: the container's root holds no right to signal another user's.
    killed = stack.inside("kill", "-KILL", *[str(pid) for pid in pids], user=APP_UID, timeout=30)
    assert killed.returncode == 0, killed.stderr[-400:]
    stack.until("the administration's process was still there", lambda: stack.admin_ports()["pids"] == [],
                timeout=OFF_WITHIN)
    stack.wait_off()
    # Cut short: the record still open, the account still active.
    record = stack.record()
    assert record["run"] == run_id and not record["closed_at"], record
    assert _account(stack, name) == {"active": True, "run": run_id, "role": "ADMIN"}
    if finisher == "session_cleanup":
        stack.until("the account was still there", lambda: _account(stack, name) is None,
                    timeout=STALE_AND_SWEPT_WITHIN)
    else:
        removed = "[OK] 1 temporary administrator(s) of a closed run removed"
        before = stack.logs().count(removed)
        restarted = stack.docker("restart", stack.vault, timeout=180)
        assert restarted.returncode == 0, restarted.stderr[-400:]
        stack.wait_serving("after docker restart")
        stack.until("the account was still there", lambda: _account(stack, name) is None, timeout=30)
        assert stack.logs().count(removed) == before + 1, stack.logs()[-3000:]
    record = stack.record()
    assert record["run"] == run_id and record["closed_at"] and record["reason"] == "exited", record
    assert _removed(stack, name) == [{"run_id": run_id, "target_username": name, "outcome": "deleted",
                                      "reason": "exited", "accounts_changed": 0, "administration_changed": 0}]


def test_an_encrypted_credential_store_fails_its_start_at_once_in_words_that_name_it(off):
    stack = off
    run_dir = "/tmp/odk-encrypted-run"
    made = stack.inside("python", "-c", "import sys; from app.core import admin_on_demand as a; "
                        "sys.exit(1 if a.prepare_run_dir(sys.argv[1]) else 0)", run_dir, user=APP_UID)
    assert made.returncode == 0, made.stderr[-400:]
    environment = {"VAULT_ADMIN_RUN_ID": uuid.uuid4().hex, "VAULT_ADMIN_UNTIL": str(int(time.time()) + 300),
                   "VAULT_ADMIN_RUN_DIR": run_dir, "MASTER_PASSWORD_HASH": "$2b$12$" + "a" * 53,
                   "MASTER_KEY_SALT": base64.b64encode(secrets.token_bytes(16)).decode()}
    for name in ("ENCRYPTION_KEY", "DATABASE_URL", "REDIS_PASSWORD", "JWT_SECRET_KEY", "ADMIN_PASSWORD"):
        environment[f"ENCRYPTED_{name}"] = "gAAAAA" + secrets.token_hex(16)
    command = ["docker", "exec", "-i", "-u", APP_UID]
    for name, value in environment.items():
        command += ["-e", f"{name}={value}"]
    command += [stack.vault, "env", "-u", "ENCRYPTION_KEY", "-u", "JWT_SECRET_KEY", "-u", "DATABASE_URL",
                "-u", "REDIS_PASSWORD", "-u", "ADMIN_PASSWORD", "python", "-m", "app.api.admin_server"]
    began = time.monotonic()
    # Its standard input stays open, as the launcher's pipe does: a process that asked for a password would wait on it.
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             env=compose_environment())
    said = []
    reader = threading.Thread(target=lambda: said.append(child.stdout.read()), daemon=True)
    reader.start()
    try:
        try:
            child.wait(timeout=60)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            reader.join(10)
            pytest.fail(f"the process was still waiting after 60 s: {b''.join(said)[-600:]!r}")
        took = time.monotonic() - began
        reader.join(10)
        text = b"".join(said).decode("utf-8", "replace")
        assert child.returncode == 1, (child.returncode, text[-800:])
        assert ("DockVault ADMIN startup failed [master-password-unavailable]: The encrypted credential store requires "
                "a master password.") in text, text[-800:]
        assert took < 30, took
    finally:
        child.stdin.close()
        if child.poll() is None:
            child.kill()
            child.wait()
        # Killing the docker client leaves the process in the container: end it there, by its run directory.
        stack.inside("python", "-c", _KILL_BY_RUN_DIR, run_dir, user=APP_UID)
        stack.inside("rm", "-rf", run_dir, user=APP_UID)


_UNDER_AN_ALARM = ("import runpy, signal, sys; signal.alarm(7); sys.argv = ['host_operator'] + sys.argv[1:]; "
                   "runpy.run_module('app.core.host_operator', run_name='__main__', alter_sys=True)")


def test_the_host_command_as_the_containers_user_answers_before_a_7_second_alarm(off):
    stack = off
    for args in (("admin-surface", "status"), ("admin-surface", "start", "--minutes", "5"),
                 ("admin-surface", "status"), ("admin-surface", "stop")):
        began = time.monotonic()
        out = stack.inside("python", "-c", _UNDER_AN_ALARM, *args, user=APP_UID, timeout=60)
        took = time.monotonic() - began
        lines = [line for line in (out.stdout or "").splitlines() if line.startswith("{")]
        assert out.returncode == 0 and lines, (args, out.returncode, out.stdout[-300:], out.stderr[-300:])
        answer = json.loads(lines[-1])
        assert answer.get("ok") is True and took < 7 + 3, (args, answer, took)
    stack.wait_off()


# A small server's limits (a deployment under the personal profile may run on one vCPU and 1 GB), the time a managing
# operator's tooling waits for the host command's answer, and how many makes are timed.
SMALL_CPUS, SMALL_MEMORY = "1", "1g"
ALARM_SECONDS = 14.0
MAKES = 5


def _env_list(*inspect):
    """The environment ``docker inspect`` (with the arguments ``inspect``) reads, as a dict."""
    out = run(["docker", *inspect, "--format", "{{json .Config.Env}}"], timeout=60)
    assert out.returncode == 0, out.stderr[-400:]
    return dict(entry.split("=", 1) for entry in json.loads(out.stdout) or [] if "=" in entry)


def _make_on_a_small_server(stack):
    """``admin-account make``, as the host's tooling asks it, in a container of its own made from the vault's image
    with a small server's limits, the vault's environment, its volumes and its network: (seconds until it answered,
    exit status, its last JSON line or {}). What the stack set in the vault's environment beyond the image's own is
    handed over by name (docker reads each value from this process), so no secret is written to a file or shown on a
    command line. The container is removed when it ends, and by its exact name if it outlives the wait; it carries the
    project's label, so a teardown after an interrupted run finds it too."""
    image = _env_list("image", "inspect", stack.candidate)
    handed = {key: value for key, value in _env_list("inspect", stack.vault).items() if image.get(key) != value}
    names = []
    for key in sorted(handed):
        names += ["-e", key]
    name = f"{stack.project}-small"
    command = ["docker", "run", "--rm", "--name", name, "--label", f"com.docker.compose.project={stack.project}",
               "--cpus", SMALL_CPUS, "--memory", SMALL_MEMORY, "--memory-swap", SMALL_MEMORY,
               "--network", f"container:{stack.vault}", "--volumes-from", stack.vault, *names,
               stack.candidate, "python", "-m", "app.core.host_operator", "admin-account", "make"]
    began = time.monotonic()
    try:
        done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=180, env={**compose_environment(), **handed})
    finally:
        took = time.monotonic() - began
        if run(["docker", "ps", "-aq", "--filter", f"name=^{name}$"], timeout=60).stdout.strip():
            run(["docker", "rm", "-f", name], timeout=60)
    lines = [line for line in (done.stdout or "").splitlines() if line.strip().startswith("{")]
    try:
        answer = json.loads(lines[-1]) if lines else {}
    except ValueError:
        answer = {}
    return took, done.returncode, answer


def test_make_answers_within_its_alarm_on_a_small_server(off, record_property):
    """The host's admin-account make on a small server: a deployment under the personal profile may run on one vCPU
    and 1 GB, and a managing operator's tooling gives up on the command after ALARM_SECONDS. While a run is open, the
    command makes an account MAKES times, each in a container of its own with those limits (the time includes that
    container's start, which the tooling's docker exec does not pay); the worst time is reported, and all but one are
    within the alarm: the machine that runs the tests may be busy with something else for one of them, and a command
    that is too slow for such a server is so each time. Each account is removed and the run stopped, whatever
    happened."""
    stack = off
    stack.start(minutes=10)
    names, times, removed = [], [], []
    try:
        for _ in range(MAKES):
            took, code, answer = _make_on_a_small_server(stack)
            made = answer.get("username") if isinstance(answer.get("username"), str) else ""
            if made:
                names.append(made)
            # Judged before the assert, and shown on a failure without the link: its token is the account's way in,
            # and pytest's account of a failed assert prints what its expression read.
            good = code == 0 and answer.get("ok") is True and made.startswith("run-admin-")
            shown = {key: value for key, value in answer.items() if key != "path"}
            assert good, (code, shown)
            times.append(took)
    finally:
        for made in names:
            removed.append(stack.host("admin-account", "remove", "--username", made, "--confirm-username", made))
        stack.stop()
    assert all(code == 0 and answer.get("removed") == 1 for answer, code in removed), removed
    assert [_account(stack, made) for made in names] == [None] * MAKES
    worst = max(times)
    record_property("worst_seconds", round(worst, 2))
    print(f"\nadmin-account make on {SMALL_CPUS} vCPU and {SMALL_MEMORY}: " + ", ".join(f"{t:.2f} s" for t in times)
          + f"; the worst {worst:.2f} s (the tooling waits {ALARM_SECONDS:.0f} s).")
    assert sorted(times)[-2] < ALARM_SECONDS, times


def test_where_api_use_https_is_false_it_serves_plain_http(stack):
    stack.wait_off()
    stack.plain = True
    stack.override()
    up = stack.compose("up", "-d", "--force-recreate", "--no-deps", "vault")
    assert up.returncode == 0, up.stderr[-600:]
    stack.wait_serving("the plain start")
    stack.start()
    status, body = stack.ask(stack.admin_port, "GET", "/health")
    assert status == 200, (status, body[:200])
    with pytest.raises((ssl.SSLError, OSError)):
        _handshake(stack.admin_port, stack.cert_path)
    stack.stop()
