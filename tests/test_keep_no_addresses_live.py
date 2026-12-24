"""A day in a vault told to keep no addresses, and then a search of everything it kept (KEEP_NO_ADDRESSES,
app/core/addresses.py).

Each vault here is a stack of its own on the image under test. People use it from known places: through a reverse
proxy that names an IPv4 and an IPv6 address, and directly from an address of this host (IPv4: the containers listen on
nothing else). They sign in, get passwords and codes wrong, move files over SFTP, open and fill links, chat and call,
and set off a leak detector, and an administrator does an administrator's work. Then each of those addresses, the
network it is in and the other ways its bytes are written (tests/_address_search.py) are looked for in

  * a dump of the whole database, and every row version its write-ahead log still holds (the volume's files);
  * every key and value of the cache, and every command the cache was sent during the day;
  * everything each container printed;
  * every file of every volume, the log pull's among them;
  * every mail sent, and what an administrator read or exported from the pages.

A search that finds nothing proves nothing alone, so the same day is spent in a vault as shipped, where the same search
must find each address in the database, the cache, the log and the volumes. The switch is then turned on over that
vault's volumes, and what was stored before must go: everything but the audit log in the first pass of the pruner, and
the audit log's addresses once its days are written anew. That takes about two hours and a half, so the test waits for
it only when ADDRESS_REMOVAL_WAIT_MINUTES gives it the time.

The limits are asked in both settings: a place that guessed too often is refused, on the web and over SFTP, and
another place is not.

It needs Linux (the test reaches the containers at their own addresses, so that they see this host's).
"""
import base64
import io
import json
import os
import random
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

from _address_search import Search
from _sf_helpers import totp
from _throwaway_stack import make_tls_folders, refuse_volumes_in_use, run, stack_volumes, tear_down
from app.core import surfaces
from conftest import host_cannot_take_a_stack

# How long to wait for the audit log's addresses to go after the switch: 0, the default, does not wait for them.
WAIT_MINUTES = float(os.environ.get("ADDRESS_REMOVAL_WAIT_MINUTES") or 0)

pytestmark = [pytest.mark.integration, pytest.mark.docker, pytest.mark.slow,
              pytest.mark.timeout(3600 + 60 * WAIT_MINUTES),
              pytest.mark.skipif(not sys.platform.startswith("linux"),
                                 reason="reaches the containers at their own addresses")]

REPO = Path(__file__).resolve().parents[1]
MAILPIT = "axllent/mailpit:v1.33.0@sha256:9b3a463be15354c0f0eba91697d80e3e0d8a5623ef0e627cacc836bc17fd5231"
HOST = "vault.example.org"
PASSWORD = "Right-Horse-42-battery"
LINK_PASSWORD = "Corr3ct-staple"


def _candidate_image():
    """The image the running stack was started from, or the one ADDRESS_TEST_IMAGE names."""
    named = os.environ.get("ADDRESS_TEST_IMAGE")
    if named:
        return named
    api = os.environ.get("VAULT_API_CONTAINER")
    if not api:
        pytest.skip("VAULT_API_CONTAINER is unset: the image under test is not known")
    out = run(["docker", "inspect", api, "--format", "{{.Config.Image}}"], timeout=60)
    if out.returncode != 0 or not out.stdout.strip():
        pytest.skip(f"cannot inspect {api}")
    return out.stdout.strip()


def _need(container_or_image, answer):
    assert answer.returncode == 0, f"{container_or_image}: {(answer.stderr or '')[-600:]}"
    return answer.stdout


# --------------------------------------------------------------------------- a vault of its own

class Vault:
    """One stack: ``layout`` "split" (web server and SFTP server in two containers) or "combined" (in one)."""

    def __init__(self, workdir, layout, **env):
        self.image = _candidate_image()
        self.project, self.workdir, self.layout = f"addr{uuid.uuid4().hex[:8]}", str(workdir), layout
        self.admin_password = "Adm1n-" + secrets.token_hex(12)
        spare = random.Random(uuid.uuid4().int)
        one, two = spare.sample(range(200, 250), 2)
        # Two networks, a /22 each: where a proxy would stand, and where people come from directly. The containers'
        # own addresses, which a mail names, are in another /24 than this host's, which is looked for.
        third = {net: 4 * spare.randint(25, 60) for net in (one, two)}
        self.inside, self.outside = (f"10.{net}.{third[net]}" for net in (one, two))
        self.proxied4 = f"45.{spare.randint(100, 249)}.{spare.randint(100, 249)}.{spare.randint(100, 249)}"
        self.proxied6 = "2a0d:" + ":".join(f"{spare.randint(0x1000, 0xffff):x}" for _ in range(7))
        self.direct4, self.proxy = (f"10.{net}.{third[net] + spare.randint(1, 3)}.{spare.randint(100, 249)}"
                                    for net in (two, one))
        self.planted = {"through a proxy, IPv4": self.proxied4, "through a proxy, IPv6": self.proxied6,
                        "directly": self.direct4, "the proxy": self.proxy}
        self.env = {
            "VAULT_DB_PASSWORD": secrets.token_hex(16),
            "ENCRYPTION_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
            "JWT_SECRET_KEY": secrets.token_hex(32),
            "ADMIN_USERNAME": "admin", "ADMIN_EMAIL": "admin@example.org", "ADMIN_PASSWORD": self.admin_password,
            "VAULT_VOLUME_PREFIX": self.project, "LOG_TOKEN_PEPPER": secrets.token_hex(24),
            "PLAN_LOG_PULL": "true", "INTERNAL_TLS": "off", "RUN_SFTP": "true", "ALLOWED_HOSTS": f"http://{HOST}",
            "TRUSTED_PROXIES": self.proxy,
            # One person does a day's work in two minutes here.
            "RATE_LIMIT_API_DEFAULT": "5000", "RATE_LIMIT_API_AUTH": "500",
            "CALL_TURN_URLS": f"turn:{HOST}:3478?transport=udp", "CALL_TURN_SECRET": secrets.token_hex(24),
            **env}
        self.volumes, self.monitor, self.started = [], None, False
        shutil.copytree(REPO / "deploy", os.path.join(self.workdir, "deploy"))
        os.makedirs(os.path.join(self.workdir, "certs"), exist_ok=True)
        make_tls_folders(self.workdir)
        self._write()

    def _write(self):
        with io.open(os.path.join(self.workdir, ".env"), "w", newline="\n") as handle:
            handle.write("\n".join(f"{k}={v}" for k, v in self.env.items()) + "\n")
        web = "vault-api"

        def nets_of(n):
            return (f"    networks: !override\n      vault-network: {{ipv4_address: {self.inside}.{n}}}\n"
                    f"      outside: {{ipv4_address: {self.outside}.{n}}}\n")
        command = '    command: ["python", "run_combined.py"]\n' if self.layout == "combined" else ""
        lines = ["services:\n",
                 f"  vault-db:\n    container_name: {self.project}-db\n",
                 f"  vault-redis:\n    container_name: {self.project}-redis\n",
                 f"  mail:\n    image: {MAILPIT}\n    container_name: {self.project}-mail\n    networks:\n"
                 "      vault-network: {}\n",
                 f"  {web}:\n    container_name: {self.project}-api\n    image: {self.image}\n    build: !reset null\n"
                 "    ports: !reset []\n" + command + nets_of(10)]
        if self.layout == "combined":
            lines[-1] += ("    environment:\n      DOCKVAULT_SFTP_CONTAINER: ''\n")
            lines.append(f"  vault-sftp:\n    container_name: {self.project}-sftp\n    image: {self.image}\n"
                         "    build: !reset null\n    ports: !reset []\n    profiles: ['not-here']\n")
        else:
            lines.append(f"  vault-sftp:\n    container_name: {self.project}-sftp\n    image: {self.image}\n"
                         "    build: !reset null\n    ports: !reset []\n" + nets_of(11))
        lines.append("networks:\n  vault-network:\n    ipam:\n      config:\n"
                     f"        - {{subnet: {self.inside}.0/22, gateway: {self.proxy}}}\n"
                     "  outside:\n    ipam:\n      config:\n"
                     f"        - {{subnet: {self.outside}.0/22, gateway: {self.direct4}}}\n")
        with io.open(os.path.join(self.workdir, "round.override.yml"), "w", newline="\n") as handle:
            handle.write("".join(lines))

    def compose(self, *args, timeout=600):
        return run(["docker", "compose", "-p", self.project, "--env-file", os.path.join(self.workdir, ".env"),
                    "-f", os.path.join(self.workdir, "deploy", "docker-compose.yml"),
                    "-f", os.path.join(self.workdir, "round.override.yml"), *args], cwd=self.workdir, timeout=timeout)

    def container(self, role):
        return f"{self.project}-{'api' if role == 'sftp' and self.layout == 'combined' else role}"

    @property
    def containers(self):
        return [self.container(r) for r in ("db", "redis", "mail", "api")] + (
            [self.container("sftp")] if self.layout == "split" else [])

    def up(self):
        if not self.volumes:
            self.volumes = stack_volumes(self.compose)
            refuse_volumes_in_use(self.volumes, self.project)
        started = self.compose("up", "-d", "--force-recreate")
        ends, healthy = time.time() + 300, False
        while started.returncode == 0 and time.time() < ends and not healthy:
            time.sleep(1)
            healthy = self._answers()
        if not healthy:
            note = f"rc={started.returncode}: {(started.stderr or '')[-600:]}"
            if host_cannot_take_a_stack(started):
                pytest.skip(f"this host cannot take another stack right now: {note}")
            logs = self.compose("logs", "--no-color", "--tail", "60", timeout=120).stdout or ""
            pytest.fail(f"the vault did not come up ({note})\n{logs[-3000:]}")
        self._watch_the_cache()

    def _answers(self):
        """Whether the web server says it is well and the SFTP server greets."""
        try:
            said = requests.get(f"http://{self.inside}.10:8000/health", headers={"Host": HOST}, timeout=5)
            with socket.create_connection((f"{self.inside}.{10 if self.layout == 'combined' else 11}", 2222), 5) as sftp:
                sftp.settimeout(5)
                return said.status_code == 200 and sftp.recv(4) == b"SSH-"
        except (OSError, requests.RequestException):
            return False

    def _watch_the_cache(self):
        """Every command the cache is sent from now on, but what is only passed on to whoever listens (PUBLISH: a call's
        setup messages carry the browsers' own addresses, and the cache keeps none of it)."""
        self.commands = getattr(self, "commands", [])
        watcher = subprocess.Popen(["docker", "exec", self.container("redis"), "redis-cli", "monitor"],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

        def read():
            for line in watcher.stdout:
                words = line.split(b"]", 1)[-1]                 # after the time and the vault's own address
                if not words.lstrip().lower().startswith(b'"publish"'):
                    self.commands.append(words)
        threading.Thread(target=read, daemon=True).start()
        self.monitor = watcher
        time.sleep(1)

    def down(self):
        if self.monitor is not None:
            self.monitor.terminate()
        left = tear_down(self.compose, self.volumes, self.project)
        assert not left, f"the stack left these behind: {left}"

    def psql(self, sql):
        return _need("psql", run(["docker", "exec", self.container("db"), "psql", "-U", "sftp_user", "-d", "sftp_db",
                                  "-v", "ON_ERROR_STOP=1", "-tAc", sql], timeout=60)).strip()

    def inside_the_web_server(self, code):
        """What a script prints that runs in the web server's container, as the vault's user."""
        return _need("api", run(["docker", "exec", "-i", "-u", "appuser", self.container("api"), "python", "-"],
                                input=code, timeout=120))

    # ----------------------------------------------------------------------- everything it kept

    def database(self) -> bytes:
        out = run(["docker", "exec", self.container("db"), "pg_dump", "-U", "sftp_user", "sftp_db"], text=False,
                  timeout=300)
        assert out.returncode == 0 and out.stdout.count(b"COPY public.") > 80, (out.stderr or b"")[-400:]
        return out.stdout

    def cache(self) -> bytes:
        """Every key and what it holds, raw."""
        said = self.inside_the_web_server(CACHE)
        rows = json.loads(said.strip().splitlines()[-1])
        assert rows, "the cache is empty: nothing was looked at"
        return b"\n".join(base64.b64decode(r) for r in rows)

    def printed(self) -> dict:
        out = {}
        for name in self.containers:
            got = subprocess.run(["docker", "logs", name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
            assert got.returncode == 0
            out[name.rsplit("-", 1)[1]] = got.stdout
        return out

    def files(self):
        """(volume, name, content) of every file of every volume."""
        self.psql("CHECKPOINT")
        for volume in self.volumes:
            tar = subprocess.Popen(
                ["docker", "run", "--rm", "--network", "none", "--user", "0", "--entrypoint", "tar", "--mount",
                 f"type=volume,src={volume},dst=/v,readonly", self.image, "-C", "/v", "-cf", "-", "."],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            with tarfile.open(fileobj=tar.stdout, mode="r|") as archive:
                for member in archive:
                    yield volume, member.name, b""                                  # a name may hold one too
                    if member.isfile():
                        yield volume, member.name, archive.extractfile(member).read()
            tar.stdout.close()
            tar.wait(timeout=60)


CACHE = r'''
import base64, json
import redis
from app.core.config import initialize_runtime
from app.core.database import cache_tls_args
active = initialize_runtime()
raw = redis.Redis(host=active.redis_host, port=active.redis_port, db=active.redis_db,
                  password=active.redis_password or None, **cache_tls_args())
out = []
for key in raw.scan_iter(count=1000):
    kind = raw.type(key)
    parts = [key]
    if kind == b"string":
        parts.append(raw.get(key) or b"")
    elif kind == b"hash":
        for k, v in raw.hgetall(key).items():
            parts += [k, v]
    elif kind == b"list":
        parts += raw.lrange(key, 0, -1)
    elif kind == b"set":
        parts += raw.smembers(key)
    elif kind == b"zset":
        parts += raw.zrange(key, 0, -1)
    elif kind == b"stream":
        for _id, fields in raw.xrange(key):
            for k, v in fields.items():
                parts += [k, v]
    else:
        assert kind == b"none", kind                 # it ended meanwhile
    out.append(base64.b64encode(b"\n".join(parts)).decode())
print(json.dumps(out))
'''


# --------------------------------------------------------------------------- the people, and where they are

class Person:
    """Someone at one place. ``read`` is everything they were answered, kept by who it was told."""

    def __init__(self, vault, name, place, read):
        self.vault, self.name, self.read, self.token, self.password = vault, name, read, None, None
        self.http = requests.Session()
        self.http.trust_env = False
        self.http.headers["Host"] = HOST
        self.http.headers["User-Agent"] = "a-day-in-the-vault/1.0"
        if place.startswith("through"):
            self.http.headers["X-Forwarded-For"] = vault.planted[place]
        network = vault.outside if place == "directly" else vault.inside       # which address of this host they see
        self.base = f"http://{network}.10:8000"
        self.sftp_host = f"{network}.{10 if vault.layout == 'combined' else 11}"

    def ask(self, method, path, want=200, **kw):
        headers = dict(kw.pop("headers", {}))
        if self.token:
            headers.setdefault("Authorization", f"Bearer {self.token}")
        answer = self.http.request(method, self.base + path, headers=headers, timeout=60, **kw)
        if answer.status_code == 403 and self.password and "step_up" in answer.text:
            action = answer.json()["detail"]["action"]
            step = self.http.post(self.base + "/auth/second-factor/step-up", timeout=60, headers=headers,
                                  json={"action": action, "method": "password", "code": self.password})
            assert step.status_code == 200, (path, step.status_code, step.text[:300])
            answer = self.http.request(method, self.base + path, timeout=60,
                                       headers={**headers, "X-Second-Factor": step.json()["receipt"]}, **kw)
        wanted = want if isinstance(want, tuple) else (want,)
        assert answer.status_code in wanted, (self.name, method, path, answer.status_code, answer.text[:400])
        self.read.append((f"{method} {path}", answer.content))
        return answer

    def get(self, path, want=200, **kw):
        return self.ask("GET", path, want, **kw)

    def post(self, path, body=None, want=200, **kw):
        return self.ask("POST", path, want, **({"json": body} if body is not None else {}), **kw)

    def put(self, path, body, want=200):
        return self.ask("PUT", path, want, json=body)

    def signs_in(self, username, password, want=200, code=None):
        self.token = None
        answer = self.post("/auth/login", {"username": username, "password": password}, want)
        if want != 200:
            return answer
        said = answer.json()
        if said.get("second_factor_required"):
            assert code, "asked for a second factor nobody has"
            self.post("/auth/second-factor/verify", {"method": "totp", "code": "000000"}, (400, 401, 403),
                      headers={"Authorization": f"Bearer {said['pre_auth_token']}"})
            said = self.post("/auth/second-factor/verify", {"method": "totp", "code": code()},
                             headers={"Authorization": f"Bearer {said['pre_auth_token']}"}).json()
        self.token, self.password = said["access_token"], password
        return answer

    def sftp(self, username, password=None, key=None, work=None):
        """Sign in over SFTP: what ``work`` answers with the open session, or None when the sign-in is refused."""
        import paramiko
        transport = None
        try:
            transport = paramiko.Transport((self.sftp_host, 2222))
            transport.banner_timeout = 30
            transport.connect()
            if key is not None:
                transport.auth_publickey(username, key)
            else:
                transport.auth_password(username, password, fallback=False)
            session = paramiko.SFTPClient.from_transport(transport)
            return work(session) if work else session.listdir("/")
        except (paramiko.SSHException, EOFError, ConnectionError):
            return None
        finally:
            if transport is not None:
                transport.close()


def _users_of(vault, admin, made):
    for name in made:
        admin.post("/users", {"username": name, "email": f"{name}@example.org", "password": PASSWORD, "role": "user"},
                   (200, 201))


def _a_day(vault) -> SimpleNamespace:
    """What one day in a vault holds, from every place. Each step says what it must be answered, so the day is
    lived and not only asked for."""
    read = []
    proxied4, proxied6, direct4, proxy = vault.planted
    places = {name: lambda who="someone", place=name: Person(vault, who, place, read) for name in vault.planted}
    admin = places[proxied4]("admin")
    admin.signs_in("admin", vault.admin_password)
    me = admin.get("/auth/session").json()

    # An administrator sets the vault up: links, calls, mail, the log pull.
    admin.put("/settings", {"public_file_links_enabled": True, "public_note_links_enabled": True,
                            "public_receivers_enabled": True, "public_note_link_user_cap": 50,
                            "public_receiver_user_cap": 50})
    admin.put("/settings/managed/chat_calls_enabled", {"value": True}, (200, 404))
    admin.post("/email/profiles", {"name": "post", "smtp_server": "mail", "smtp_port": 1025, "use_tls": False,
                                   "from_email": "vault@example.org", "from_name": "Vault"}, (200, 201))
    admin.put("/settings/logs", {"flags": {"web": True, "sftp": True}})
    puller = admin.post("/settings/logs", {"name": "collector", "scope": ["web", "sftp"]}).json()["token"]
    ada, bob, cy = "ada" + secrets.token_hex(2), "bob" + secrets.token_hex(2), "cy" + secrets.token_hex(2)
    _users_of(vault, admin, (ada, bob, cy))

    # Everybody gets something wrong first, and then signs in.
    for place in (proxied4, proxied6, direct4):
        guesser = places[place]("guesser")
        guesser.signs_in("nobody-" + secrets.token_hex(3), "wrong", 401)
        guesser.signs_in(ada, "wrong", 401)
        guesser.post("/auth/forgot-password", {"identifier": "nobody@example.org"}, (202, 403, 404))
        guesser.get("/invites/" + secrets.token_urlsafe(24), 404)
    a, b, c = places[proxied6]("ada"), places[direct4]("bob"), places[proxied4]("cy")
    a.signs_in(ada, PASSWORD), b.signs_in(bob, PASSWORD), c.signs_in(cy, PASSWORD)
    ids = {who.name: who.get("/users/me").json()["id"] for who in (a, b, c)}

    # A second factor, a wrong code and a right one.
    seed = b.post("/users/me/second-factor/totp/enroll", {"current_password": PASSWORD}).json()["secret"]
    b.post("/users/me/second-factor/totp/confirm", {"code": totp(seed)})
    b.post("/users/me/second-factor/recovery/acknowledge")
    b.post("/api/logout")
    b.signs_in(bob, PASSWORD, code=lambda: totp(seed, 1))

    # Files, on the web and over SFTP.
    vault_id = a.post("/vaults", {"name": "Papers", "description": ""}, (200, 201)).json()
    vault_id = (vault_id.get("vault") or vault_id)["id"]
    a.post(f"/vaults/{vault_id}/files", files=[("files", ("plan.txt", b"the plan", "text/plain"))], want=(200, 201))
    file_id = next(i["id"] for i in a.get(f"/vaults/{vault_id}/files").json()["items"] if i["name"] == "plan.txt")
    a.get(f"/vaults/{vault_id}/files/{file_id}/download")
    for who, name in ((places[direct4]("ada"), ada), (places[proxy]("cy"), cy)):
        assert who.sftp("nobody-" + secrets.token_hex(3), "wrong") is None
        assert who.sftp(name, "wrong") is None
        import paramiko
        assert who.sftp(name, key=paramiko.RSAKey.generate(2048)) is None

    def moves_files(session):
        folder = session.listdir("/")[0]
        with session.open(f"/{folder}/notes.txt", "w") as handle:
            handle.write("over sftp")
        with session.open(f"/{folder}/notes.txt") as handle:
            return handle.read()
    assert places[direct4]("ada").sftp(ada, PASSWORD, work=moves_files) == b"over sftp"
    assert places[proxy]("cy").sftp(cy, PASSWORD) is not None

    # A link to a file, a link to a note and a link that takes files, each opened by somebody with no account.
    rules = {"min_token_len": 6, "min_pin_len": 4, "password_min_len": 8, "auto_enroll_new_users": True}
    tag = admin.post("/note-link-tags", {**rules, "name": "any" + secrets.token_hex(3), "require_secret": "password",
                                         "allowed_targets": ["file", "folder", "note"]}).json()["id"]
    for place in (proxied4, proxied6, direct4):
        link = a.post("/public-links", {"vault_id": vault_id, "target_type": "file", "target_file_id": file_id,
                                        "tag_id": tag, "password": LINK_PASSWORD}).json()["token"]
        visitor = places[place]("visitor")
        visitor.get(f"/p/{link}")
        visitor.post(f"/public-links/{link}/redeem", {"secret": "not-the-word"}, 401)
        opened = visitor.post(f"/public-links/{link}/redeem", {"secret": LINK_PASSWORD}).json()
        grant = next((v for k, v in opened.items() if "grant" in k and isinstance(v, str)), None)
        visitor.get(f"/public-links/{link}/download/{file_id}", (200, 401, 403),
                    headers={"X-Link-Grant": grant or ""}, params={"grant": grant or ""})
    into = admin.post("/receiver-tags", {**rules, "name": "in" + secrets.token_hex(3), "require_secret": "none",
                                         "kind_floor": "standard", "max_total_bytes_cap": 50 << 20,
                                         "max_file_bytes_cap": 10 << 20, "retention_max_days": 30,
                                         "retention_default_days": 7}).json()["id"]
    drop = a.post("/receivers", {"tag_id": into, "max_total_bytes": 10 << 20}).json()["token"]
    for place in (proxied4, proxied6, direct4):
        sender = places[place]("sender")
        sender.get(f"/receivers/{drop}/page")
        opened = sender.post(f"/receivers/{drop}/upload-session",
                             {"filename": f"from-{secrets.token_hex(3)}.txt", "total_size": 9, "total_chunks": 1}).json()
        sender.ask("PUT", f"/receivers/{drop}/upload-session/{opened['session_id']}/chunks/0", data=b"delivered",
                   headers={"Content-Type": "application/octet-stream"})
        sender.post(f"/receivers/{drop}/upload-session/{opened['session_id']}/complete", {})
        sender.post(f"/u/{drop}", files={"file": ("by-form.txt", b"by a form")}, want=(200, 201))

    # A chat and a call, with the relay's permits.
    talk = b.post("/chat/conversations", {"people": [ids["cy"]]}).json()["conversation"]["id"]
    b.post(f"/chat/conversations/{talk}/messages", {"text": "Shall we talk?"})
    c.post(f"/chat/conversations/{talk}/messages", {"text": "Call me."})
    ends = time.time() + 40
    while not b.get("/chat/calls/config").json().get("available"):
        assert time.time() < ends, "calls were not turned on"
        time.sleep(1)
    call = b.post(f"/chat/conversations/{talk}/calls", {"kind": "audio", "device": "deviceBBBBBBBBBB"}).json()
    assert call["ice_servers"], "the relay's permit was not given"
    call = call["call"]["id"]
    c.post(f"/chat/calls/{call}/answer", {"device": "deviceCCCCCCCCCC"})
    c.get(f"/chat/calls/{call}/ice")
    for who, device, address in ((b, "deviceBBBBBBBBBB", vault.direct4), (c, "deviceCCCCCCCCCC", vault.proxied6)):
        # What a browser tells the other of where it is: passed on, and kept nowhere.
        who.post(f"/chat/calls/{call}/signal", {"device": device, "data": {"type": "candidate", "candidate": {
            "candidate": f"candidate:1 1 udp 2122260223 {address} 54321 typ host", "sdpMid": "0", "sdpMLineIndex": 0}}})
    b.post(f"/chat/calls/{call}/end", {"device": "deviceBBBBBBBBBB"})

    # A credential for a while, a device's search, an invitation used, a password reset asked for.
    c.post("/auth/temp-credentials", {"vault_ids": [], "permissions": ["file.read"], "validity_minutes": 30},
           (200, 201, 400, 403, 422))
    invited = "eve" + secrets.token_hex(2)
    asked = admin.post("/invites", {"username": invited, "email": f"{invited}@example.org", "role": "user"},
                       (200, 201)).json()
    invitation = re.search(r"invite[/=]([\w-]{16,})", json.dumps(asked))
    token = asked.get("token") or (invitation.group(1) if invitation else None)
    assert token, f"the invitation's link was not found in {sorted(asked)}"
    guest = places[proxied6]("eve")
    guest.get(f"/invites/{token}")
    guest.post(f"/invites/{token}/accept", {"username": invited, "password": PASSWORD,
                                            "email": f"{invited}@example.org"}, (200, 201))
    admin.post(f"/users/{ids['bob']}/send-reset-link", {}, (200, 202, 400, 403))

    # A leak detector: a decoy's secret turns up in what somebody reads, from each kind of place.
    decoy = _need("api", run(["docker", "exec", vault.container("api"), "cat", "/app/storage/.backup-credentials"],
                             timeout=30))
    secret = max(re.findall(r"[A-Za-z0-9_\-+/=]{16,}", decoy), key=len)
    for who in (a, b, c):
        note = who.post("/notes", {"title": "found this", "body": f"what is {secret} ?"}, (200, 201)).json()
        note = (note.get("note") or note).get("id")
        if note:
            who.get(f"/notes/{note}", (200, 404, 405, 500, 503))
        who.get("/notes", (200, 500, 503))

    # One account guessed at from one place until that place is refused, on the web and over SFTP; another is not.
    codes = [places[direct4]("guesser").signs_in(cy, f"guess-{n}", (401, 423, 429)).status_code for n in range(12)]
    assert codes[0] == 401 and codes[-1] in (423, 429), codes
    places[direct4]("cy").signs_in(cy, PASSWORD, (401, 423, 429))
    assert places[direct4]("cy").sftp(cy, PASSWORD) is None, "SFTP did not know of the place the web refuses"
    places[proxied4]("cy").signs_in(cy, PASSWORD)
    assert places[proxy]("cy").sftp(cy, PASSWORD) is not None, "another place was refused too"

    # And what an administrator looks at at the end of it.
    told = []
    admin.read = told
    time.sleep(6)                                    # the request log and the counts are written every few seconds
    pages = [route[4:] for route in surfaces.ROUTES if route.startswith("GET /") and "{" not in route
             and not route.startswith(("GET /logs", "GET /auth/sso"))]
    answers = {page: admin.get(page, (200, 204, 400, 401, 403, 404, 405, 409, 422, 503)).status_code
               for page in [*pages, "/activity/events?limit=200", "/activity/export?format=ndjson"]}
    assert sum(1 for status in answers.values() if status == 200) >= 80, answers
    assert {answers[p] for p in ("/activity/events", "/activity/summary", "/activity/export", "/activity/now",
                                 "/audit/log", "/api/security/alerts", "/settings/recording")} == {200}, answers
    # The one page that shows an address in every vault: the asker's own of this moment, beside the networks they may
    # keep the administration to. It is read from the request, and must be the only one there.
    at, access = next((n, json.loads(said)) for n, (page, said) in enumerate(told) if page == "GET /settings/admin-access")
    assert access.pop("you")["address"] == vault.proxied4
    told[at] = ("GET /settings/admin-access", json.dumps(access).encode())
    a.get("/notifications", (200, 404)), a.get("/users/me/sessions", (200, 404))
    collector = places[proxied6]("collector")
    collector.read = told
    for service in ("web", "sftp"):
        pulled = collector.get(f"/logs?service={service}&tail=5000", headers={"Authorization": f"Bearer {puller}"}).json()
        assert vault.layout == "split" and service == "sftp" or len(pulled["lines"]) > 20, (service, pulled)
    mails = json.loads(vault.inside_the_web_server(MAILS))
    assert mails, "no mail was sent"
    return SimpleNamespace(told=told, read=read, mails=mails, admin=admin, places=places, me=me, people=(ada, bob, cy))


MAILS = r'''
import json, urllib.request
def get(path):
    return urllib.request.urlopen("http://mail:8025/api/v1/" + path, timeout=20).read().decode()
print(json.dumps([get("message/%s/raw" % m["ID"]) for m in json.loads(get("messages?limit=500"))["messages"]]))
'''


def _everything_kept(vault, day):
    """(where, what) of everything the vault kept or gave out."""
    yield "database", vault.database()
    yield "cache", vault.cache()
    yield "cache's commands", b"".join(vault.commands)
    for role, said in vault.printed().items():
        yield f"log of {role}", said
    for volume, name, content in vault.files():
        kind = volume[len(vault.project) + 1:]
        yield f"volume {kind}: {name}", content or name.encode()
    for number, mail in enumerate(day.mails if day else ()):
        yield f"mail {number}", mail.encode()
    for page, said in (day.told if day else ()):
        yield f"administrator's {page}", said


def _where(vault, day=None, but=()):
    """{place: {where it was found: [(form, text around it)]}} over everything the vault kept."""
    search, out, looked = Search(vault.planted), {}, 0
    for where, what in _everything_kept(vault, day):
        looked += 1
        if where.startswith(tuple(but)) if but else False:
            continue
        for name, forms in search.found(what).items():
            out.setdefault(name, {})[where] = forms
    assert looked > 500, f"only {looked} things were looked at"
    return out


def _told(found):
    return "\n".join(f"{name} in {where}: {form}: {around!r}" for name, places in found.items()
                     for where, forms in places.items() for form, around in forms)[:6000]


@pytest.mark.parametrize("layout", ["split", "combined"])
def test_after_a_day_of_use_no_address_is_anywhere(tmp_path, layout):
    vault = Vault(tmp_path, layout, KEEP_NO_ADDRESSES="true")
    try:
        vault.up()
        day = _a_day(vault)
        assert day.me["keeps_no_addresses"] is True
        found = _where(vault, day)
        assert not found, _told(found)
        # The limits counted under a stand-in, which no log shows; and nothing broke on the way.
        assert b"place-" in vault.cache() or b"place-" in b"".join(vault.commands), "no limit used a stand-in"
        said = b"".join(vault.printed().values())
        assert b"place-" not in said and b"Traceback" not in said, said[-2000:]
    finally:
        vault.down()


def test_as_shipped_the_same_search_finds_them_and_the_switch_takes_them_out(tmp_path):
    vault = Vault(tmp_path, "split")
    try:
        vault.up()
        day = _a_day(vault)
        assert "keeps_no_addresses" not in day.me
        found = _where(vault, day)
        for name in vault.planted:
            kinds = {re.split(r"[ :]", where)[0] for where in found.get(name, {})}
            assert {"database", "cache", "log", "volume", "administrator's"} <= kinds, (name, sorted(found.get(name, {})))
        assert any(where.startswith("mail") for places in found.values() for where in places), "no mail named one"

        # Turned on: the containers are made anew, over the same volumes.
        vault.env["KEEP_NO_ADDRESSES"] = "true"
        vault._write()
        vault.monitor.terminate()
        vault.commands = []
        vault.up()
        _the_switch_takes_them_out(vault, day)
    finally:
        vault.down()


def _the_switch_takes_them_out(vault, day):
    admin = Person(vault, "admin", "through a proxy, IPv4", [])
    admin.signs_in("admin", vault.admin_password)
    assert admin.get("/auth/session").json()["keeps_no_addresses"] is True
    assert vault.psql("SELECT count(*) FROM audit_logs WHERE action = 'address_keeping_changed'") == "1"
    ends = time.time() + 240
    while True:
        status = admin.get("/settings/recording").json()["addresses"]
        stored = vault.psql("SELECT value->>'stored' FROM system_settings WHERE key = 'address_keeping'") == "true"
        if stored and len(status["waits"]) == 1 and "audit log" in status["waits"][0]:
            break
        assert time.time() < ends, status
        time.sleep(5)
    # Everything but the audit log and what the database's files still hold of it is done with the first pass.
    dump = vault.database()
    tables = {}
    for block in re.finditer(rb"^COPY public\.(\w+) .*?^\\\.$", dump, re.S | re.M):
        got = Search(vault.planted).found(block.group(0))
        if got:
            tables[block.group(1).decode()] = got
    assert set(tables) <= {"audit_logs"}, _told({t: {n: f for n, f in g.items()} for t, g in tables.items()})
    assert "audit_logs" in tables, "the audit log's addresses are still to go at this point"
    rest = _where(vault, but=("database", "volume vault_pg_data"))
    assert not rest, _told(rest)

    if not WAIT_MINUTES:
        return
    began = time.time()
    while True:
        admin.signs_in("admin", vault.admin_password)
        status = admin.get("/settings/recording").json()["addresses"]
        if status["cleared_at"]:
            break
        assert time.time() < began + WAIT_MINUTES * 60, status
        time.sleep(60)
    print(f"the audit log's addresses were gone {(time.time() - began) / 60:.0f} minutes after the rest")
    left = Search(vault.planted).found(vault.database())
    assert not left, _told({n: {"database": f} for n, f in left.items()})
    assert b"the addresses this vault stored before are gone" in vault.printed()["api"]
    kept = vault.psql("SELECT count(*) FROM audit_logs WHERE action LIKE 'login%'")
    assert int(kept) > 5, "the rows themselves were to stay"
    # The chain over the rows as they are now still verifies.
    checked = run(["docker", "exec", "-u", "appuser", vault.container("api"), "python", "-m",
                   "app.core.audit_integrity", "verify", "--json"], timeout=600)
    print(checked.stdout[-1500:])
    assert checked.returncode == 0, (checked.stdout or "")[-1500:] + (checked.stderr or "")[-1500:]
    integrity = admin.get("/activity/integrity").json()
    assert not integrity["failures"] and not integrity["stopped"], integrity
