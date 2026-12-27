"""A day in a vault told to keep no addresses, and then a search of everything it kept (KEEP_NO_ADDRESSES,
app/core/addresses.py).

Each vault here is a stack of its own on the image under test. People use it from known places: through a reverse
proxy that names an IPv4 and an IPv6 address, and directly from an address of this host (IPv4: the containers listen on
nothing else). They sign in, get passwords and codes wrong, keep a page's live connection open, move files over SFTP,
open and fill links, chat and call, and set off a leak detector, and an administrator does an administrator's work.
Then each of those addresses, the network it is in and the other ways its bytes are written (tests/_address_search.py)
are looked for in

  * a dump of the whole database, the statistics it keeps of its columns' values, and every row version its write-ahead
    log still holds (the volume's files);
  * every key and value of the cache, and every command the cache was sent during the day;
  * everything each container printed;
  * every file of every volume, the log pull's among them;
  * every mail sent, every answer anybody got, and what an administrator read or exported from the pages.

A search that finds nothing proves nothing alone, so the same day is spent in a vault as shipped, where the same search
must find each address in the database, the cache, the log and the volumes. The switch is then turned on over that
vault's volumes, with the cache running on as `docker compose up` leaves it, and what was stored before must go:
everything but the audit log in the first pass of the pruner, the cache's copy on its disk among it, and the audit
log's addresses once its days are written anew. That takes about two hours and a half, so the test waits for
it only when ADDRESS_REMOVAL_WAIT_MINUTES gives it the time.

As shipped, the cache's folder is in memory. ADDRESS_TEST_CACHE=disk gives it a volume, an append-only file and a copy
every few seconds, as an operator may: the search then reads that volume too.

The administration on demand is a process of its own: its part of the day is a test of its own, in both settings. So
is the day of the passkeys, which only a browser can make: it needs an address a passkey can be made for, and gets
"localhost".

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
from _call_keyed import V1, key_of
from _sf_helpers import totp
from _throwaway_stack import make_tls_folders, refuse_volumes_in_use, run, stack_volumes, tear_down
from app.core import surfaces
from conftest import create_zk_vault, host_cannot_take_a_stack, zk_chunked_upload

# How long to wait for the audit log's addresses to go after the switch: 0, the default, does not wait for them.
WAIT_MINUTES = float(os.environ.get("ADDRESS_REMOVAL_WAIT_MINUTES") or 0)
CACHE_ON_DISK = os.environ.get("ADDRESS_TEST_CACHE") == "disk"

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
        env.setdefault("ALLOWED_HOSTS", f"http://{HOST}")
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
            "PLAN_LOG_PULL": "true", "INTERNAL_TLS": "off", "RUN_SFTP": "true",
            "TRUSTED_PROXIES": self.proxy,
            # One person does a day's work in two minutes here.
            "RATE_LIMIT_API_DEFAULT": "5000", "RATE_LIMIT_API_AUTH": "500",
            "CALL_TURN_URLS": f"turn:{HOST}:3478?transport=udp", "CALL_TURN_SECRET": secrets.token_hex(24),
            **env}
        self.volumes, self.monitor, self.started = [], None, False
        shutil.copytree(REPO / "deploy", os.path.join(self.workdir, "deploy"))
        if CACHE_ON_DISK:
            file = Path(self.workdir, "deploy", "docker-compose.yml")
            shipped = file.read_text(encoding="utf-8")
            assert shipped.count('redis-server "$$conf"') == 1
            file.write_text(shipped.replace('redis-server "$$conf"',
                                            'redis-server "$$conf" --appendonly yes --save 5 1'), encoding="utf-8")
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
                 f"  vault-redis:\n    container_name: {self.project}-redis\n" + (
                     "    tmpfs: !override [/tmp, '/run/redis:size=1m', '/run/redis-tools:exec,size=1m']\n"
                     "    volumes: ['vault_redis_data:/data']\n" if CACHE_ON_DISK else ""),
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
        if CACHE_ON_DISK:
            lines.append(f"volumes:\n  vault_redis_data:\n    name: {self.project}_vault_redis_data\n")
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

    def up(self, *only):
        """Start it, or make the services named ``only`` anew and leave the others running."""
        if not self.volumes:
            self.volumes = stack_volumes(self.compose)
            refuse_volumes_in_use(self.volumes, self.project)
        started = self.compose("up", "-d", "--force-recreate", *(("--no-deps", *only) if only else ()))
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
            sftp_host = f"{self.inside}.{10 if self.layout == 'combined' else 11}"
            with socket.create_connection((sftp_host, 2222), 5) as sftp:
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

    def statistics(self) -> bytes:
        """The samples the database keeps of its columns' values, as they are now."""
        return self.psql("SELECT concat_ws(' ', tablename || '.' || attname, most_common_vals::text, "
                         "histogram_bounds::text) FROM pg_stats WHERE schemaname = 'public'").encode()

    def caches_copy(self) -> bytes:
        """What the cache last wrote of itself to its disk (in memory as shipped, and no volume): its copy, and its
        append-only file where it keeps one."""
        return run(["docker", "exec", self.container("redis"), "find", "/data", "-type", "f", "-exec", "cat", "{}", "+"],
                   text=False, timeout=60).stdout

    def cache(self) -> bytes:
        """Every key and what it holds, raw."""
        said = self.inside_the_web_server(CACHE)
        rows = json.loads(said.strip().splitlines()[-1])
        assert rows, "the cache is empty: nothing was looked at"
        return b"\n".join(base64.b64decode(r) for r in rows)

    def printed(self) -> dict:
        out = {}
        for name in self.containers:
            got = subprocess.run(["docker", "logs", name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 timeout=120)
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

    def __init__(self, vault, name, place, read, port=8000):
        self.vault, self.name, self.read, self.token, self.password = vault, name, read, None, None
        self.http = requests.Session()
        self.http.trust_env = False
        self.http.headers["Host"] = HOST
        self.http.headers["User-Agent"] = "a-day-in-the-vault/1.0"
        if place.startswith("through"):
            self.http.headers["X-Forwarded-For"] = vault.planted[place]
        network = vault.outside if place == "directly" else vault.inside       # which address of this host they see
        self.base = f"http://{network}.10:{port}"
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

    def keeps_a_page_open(self, taken=True):
        """Open the live connection a page keeps, sign in on it when signed in, and wait for a word or its end."""
        import websocket
        header = {k: v for k, v in self.http.headers.items() if k in ("X-Forwarded-For", "User-Agent")}
        try:
            live = websocket.create_connection(self.base.replace("http", "ws", 1) + "/ws/monitor", timeout=20, host=HOST,
                                               header=header, origin=f"http://{HOST}", http_no_proxy=["*"])
        except websocket.WebSocketBadStatusException as refused:
            assert not taken, (self.name, refused.status_code)
            return
        try:
            live.send(json.dumps({"type": "auth", "token": self.token or "nobody"}))
            self.read.append(("the live connection", str(live.recv()).encode()))
        except websocket.WebSocketConnectionClosedException:
            assert self.token is None, self.name
        finally:
            live.close()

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
        guesser.keeps_a_page_open()
    a, b, c = places[proxied6]("ada"), places[direct4]("bob"), places[proxied4]("cy")
    a.signs_in(ada, PASSWORD), b.signs_in(bob, PASSWORD), c.signs_in(cy, PASSWORD)
    ids = {who.name: who.get("/users/me").json()["id"] for who in (a, b, c)}
    for who in (a, b, c):
        who.keeps_a_page_open()
    assert b"ws_connect" in b"".join(vault.commands), "nobody counted who opens a live connection"

    # A second factor, a wrong code and a right one.
    seed = b.post("/users/me/second-factor/totp/enroll", {"current_password": PASSWORD}).json()["secret"]
    spare_codes = b.post("/users/me/second-factor/totp/confirm", {"code": totp(seed)}).json()["recovery_codes"]
    b.post("/users/me/second-factor/recovery/acknowledge")
    b.post("/api/logout")
    b.signs_in(bob, PASSWORD, code=lambda: totp(seed, 1))
    held = places[proxied6]("bob").post("/auth/login", {"username": bob, "password": PASSWORD}).json()["pre_auth_token"]
    places[proxied6]("bob").post("/auth/second-factor/verify", {"method": "recovery", "code": spare_codes[0]},
                                 headers={"Authorization": f"Bearer {held}"})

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
        file = {"filename": f"from-{secrets.token_hex(3)}.txt", "total_size": 9, "total_chunks": 1}
        opened = sender.post(f"/receivers/{drop}/upload-session", file).json()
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
    call = b.post(f"/chat/conversations/{talk}/calls",
                  {"kind": "audio", "device": "deviceBBBBBBBBBB", "media": V1}).json()
    assert call["ice_servers"], "the relay's permit was not given"
    call = call["call"]["id"]
    c.post(f"/chat/calls/{call}/answer",
           {"device": "deviceCCCCCCCCCC", "media": V1, "key": key_of("deviceCCCCCCCCCC")})
    c.get(f"/chat/calls/{call}/ice")
    for who, device, address in ((b, "deviceBBBBBBBBBB", vault.direct4), (c, "deviceCCCCCCCCCC", vault.proxied6)):
        # What a browser tells the other of where it is: passed on, and kept nowhere.
        who.post(f"/chat/calls/{call}/signal", {"device": device, "data": {"type": "candidate", "candidate": {
            "candidate": f"candidate:1 1 udp 2122260223 {address} 54321 typ host", "sdpMid": "0", "sdpMLineIndex": 0}}})
    b.post(f"/chat/calls/{call}/end", {"device": "deviceBBBBBBBBBB"})

    # Credentials for a while, one used on the web and one over SFTP (each signs in once); an invitation used; a
    # password reset asked for.
    lent, lent_too = (a.post("/auth/temp-credentials", {"validity_minutes": 30, "vault_access_mode": "all"},
                             (200, 201)).json() for _ in range(2))
    places[proxied4]("somebody lent it").signs_in(lent["temp_username"], lent["credential"])
    assert places[direct4]("somebody lent it").sftp(lent_too["temp_username"], lent_too["credential"]) is not None
    told_of = vault.psql("SELECT body FROM notifications WHERE type IN ('temp_login', 'second_factor_recovery_used')")
    assert told_of.count("\n") >= 1, told_of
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

    # Files between vaults, many deleted at once, a vault's password, a group call, and a sign-in that a browser asks a
    # provider for without a press.
    _what_moves_and_goes(a, b, admin, vault_id, file_id)
    _a_group_call(vault, admin, (b, c, a), ids)
    for place in (proxied4, proxied6, direct4):
        passer_by = places[place]("somebody whose browser signs them in")
        passer_by.get("/auth/sso/quiet", 401)
        passer_by.post("/auth/sso/nobody/quiet", {}, (400, 403, 404, 409, 422))
        passer_by.post("/auth/sso/quiet/finish", {}, (400, 401, 403, 404, 422))
    guest.signs_in(invited, PASSWORD)
    guest.get("/auth/sso/quiet")
    guest.ask("PATCH", "/users/me", json={"current_password": PASSWORD, "new_password": PASSWORD + "-new"})
    guest.signs_in(invited, PASSWORD + "-new")
    told_of += vault.psql("SELECT title || ' ' || body FROM notifications WHERE type LIKE '%password%'")
    assert "password" in told_of.lower(), "nobody was told of the new password"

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
    time.sleep(6)                                    # the request log and the counts are written every few seconds
    told = _the_administrators_pages(vault, admin)
    a.get("/notifications", (200, 404)), a.get("/users/me/sessions", (200, 404))
    collector = places[proxied6]("collector")
    collector.read = told
    for service in ("web", "sftp"):
        pulled = collector.get(f"/logs?service={service}&tail=5000", headers={"Authorization": f"Bearer {puller}"})
        lines = pulled.json()["lines"]
        assert vault.layout == "split" and service == "sftp" or len(lines) > 20, (service, lines)
    mails = json.loads(vault.inside_the_web_server(MAILS))
    assert mails, "no mail was sent"
    return SimpleNamespace(told=told, answers=read, mails=mails, me=me, notices=told_of)


def _what_moves_and_goes(a, b, admin, papers, file_id):
    """``a``'s files between vaults, one of them a zero-knowledge one, and many deleted in one request; a vault that
    asks for its password, and a password of their own that ``b`` changes."""
    def as_the_tests_ask(who):
        def way(method):
            return lambda path, **kw: who.ask(method, path, tuple(range(200, 500)), **kw)
        return SimpleNamespace(get=way("GET"), post=way("POST"), put=way("PUT"),
                               user=who.get("/users/me").json())

    browser = as_the_tests_ask(a)
    sealed = create_zk_vault(browser)["id"]
    secret = zk_chunked_upload(browser, sealed, "s.txt", b"s" * 92, b"k" * 32)
    for source, file, dest in ((papers, file_id, sealed), (sealed, secret, papers)):
        a.post(f"/vaults/{source}/files/{file}/carry", {"dest_vault_id": dest, "action": "copy"})
        a.get(f"/vaults/{source}/files/{file}/download", (200, 206),
              headers={"X-Carried-File": "1", "Range": "bytes=0-3"})
    copied = a.post(f"/vaults/{papers}/files", files=[("files", ("s copy.txt", b"y" * 64, "text/plain"))],
                    want=(200, 201)).json()["files"][0]["id"]
    a.post(f"/vaults/{sealed}/files/{secret}/carried", {"dest_vault_id": papers, "new_file_id": copied, "size": 64,
                                                        "action": "copy", "name_mark": "any"}, (200, 409))
    many = [a.post(f"/vaults/{papers}/files", files=[("files", (f"old {n}.txt", b"old", "text/plain"))],
                   want=(200, 201)).json()["files"][0]["id"] for n in range(3)]
    gone = a.post(f"/vaults/{papers}/files/delete", {"ids": [*many, str(uuid.uuid4())]}).json()
    assert gone["deleted"] == 3, gone

    word = "The-word-of-this-1"
    locked = b.post("/vaults", {"name": "Locked", "description": "", "password": word}, (200, 201)).json()
    locked = (locked.get("vault") or locked)["id"]
    b.post(f"/vaults/{locked}/receipts", {"password": "not-the-word"}, (401, 403))
    receipt = b.post(f"/vaults/{locked}/receipts", {"password": word}).json()["open"]
    b.get(f"/vaults/{locked}/files", headers={"X-Vault-Receipt": receipt})
    b.ask("PATCH", "/users/me", 400, json={"current_password": "wrong", "new_password": PASSWORD + "-2"})


def _a_group_call(vault, admin, people, ids):
    """Three people in a group call, each in it from another place."""
    b, c, a = people
    admin.put("/settings/managed/chat_group_calls_enabled", {"value": True})
    ends = time.time() + 60
    while not (b.get("/chat/config").json().get("settings") or {}).get("group_calls"):
        assert time.time() < ends, "group calls were not turned on"
        time.sleep(3)
    talk = b.post("/chat/conversations", {"people": [ids["cy"], ids["ada"]], "title": "All of us"}).json()
    talk, tabs = talk["conversation"]["id"], {b: "groupBBBBBBBBBB1", c: "groupCCCCCCCCCC1", a: "groupAAAAAAAAAA1"}
    call = b.post(f"/chat/conversations/{talk}/group-call",
                  {"kind": "audio", "device": tabs[b], "media": V1, "key": key_of(tabs[b])}).json()["call"]["id"]
    for who, address in ((c, vault.proxied4), (a, vault.proxied6)):
        who.post(f"/chat/group-calls/{call}/join", {"device": tabs[who], "media": V1, "key": key_of(tabs[who])})
        who.get(f"/chat/group-calls/{call}/ice")
        where = {"candidate": f"candidate:1 1 udp 2122260223 {address} 54321 typ host", "sdpMid": "0",
                 "sdpMLineIndex": 0}
        who.post(f"/chat/group-calls/{call}/signal", {"device": tabs[who], "to_user": ids["bob"], "to_device": tabs[b],
                                                      "data": {"type": "candidate", "candidate": where}})
    for who in (a, c, b):
        who.post(f"/chat/group-calls/{call}/leave", {"device": tabs[who]})


def _the_administrators_pages(vault, admin) -> list:
    """(page, answer) of every page without a name in its path, asked by ``admin``, who comes through the proxy."""
    admin.read = told = []
    pages = [route[4:] for route in surfaces.ROUTES if route.startswith("GET /") and "{" not in route
             and not route.startswith(("GET /logs", "GET /auth/sso"))]
    answers = {page: admin.get(page, (200, 204, 400, 401, 403, 404, 405, 409, 422, 503)).status_code
               for page in [*pages, "/activity/events?limit=200", "/activity/export?format=ndjson"]}
    assert sum(1 for status in answers.values() if status == 200) >= 80, answers
    assert {answers[p] for p in ("/activity/events", "/activity/summary", "/activity/export", "/activity/now",
                                 "/audit/log", "/api/security/alerts", "/settings/recording")} == {200}, answers
    # The one page that shows an address in every vault: the asker's own of this moment, beside the networks they may
    # keep the administration to. It is read from the request, and must be the only one there.
    at = [page for page, _ in told].index("GET /settings/admin-access")
    access = json.loads(told[at][1])
    assert access.pop("you")["address"] == vault.proxied4
    told[at] = (told[at][0], json.dumps(access).encode())
    return told


MAILS = r'''
import json, urllib.request
def get(path):
    return urllib.request.urlopen("http://mail:8025/api/v1/" + path, timeout=20).read().decode()
print(json.dumps([get("message/%s/raw" % m["ID"]) for m in json.loads(get("messages?limit=500"))["messages"]]))
'''


def _everything_kept(vault, day):
    """(where, what) of everything the vault kept or gave out."""
    yield "database", vault.database()
    vault.psql("ANALYZE")
    yield "database's statistics", vault.statistics()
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
    for page, said in (day.answers if day else ()):
        yield f"answer to somebody's {page}", said


def _where(vault, day=None, but=(), without=b""):
    """{place: {where it was found: [(form, text around it)]}} over everything the vault kept, but what is in the places
    ``but`` and, everywhere, the words ``without``."""
    search, out, looked = Search(vault.planted), {}, 0
    for where, what in _everything_kept(vault, day):
        looked += 1
        if where.startswith(tuple(but)) if but else False:
            continue
        for name, forms in search.found(what.replace(without, b"") if without else what).items():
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
            places = sorted(found.get(name, {}))
            kinds = {re.split(r"[ :]", where)[0] for where in places}
            assert {"database", "database's", "cache", "cache's", "log", "volume", "administrator's"} <= kinds, (
                name, places)
        assert vault.proxied4 in day.notices and vault.proxied6 in day.notices, day.notices
        _need("the cache", run(["docker", "exec", vault.container("redis"), "redis-cli", "save"], timeout=60))
        assert not CACHE_ON_DISK or f"{vault.project}_vault_redis_data" in vault.volumes
        assert Search(vault.planted).found(vault.caches_copy()), "the cache's copy names none: nothing to take out"

        # Turned on: the vault's own containers are made anew, over the same volumes, and the others run on.
        vault.env["KEEP_NO_ADDRESSES"] = "true"
        vault._write()
        vault.monitor.terminate()
        vault.commands = []
        vault.up("vault-api", "vault-sftp")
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
    # Nor do the statistics of the tables that are done, nor the copy the cache wrote of itself since.
    sampled = {}
    for column in vault.statistics().split(b"\n"):
        got = Search(vault.planted).found(column)
        if got:
            sampled[column.split(b" ", 1)[0].decode()] = got
    assert {name.split(".")[0] for name in sampled} <= {"audit_logs", "security_alerts", "security_records"}, _told(sampled)
    ends = time.time() + 30
    while (left := Search(vault.planted).found(vault.caches_copy())) and time.time() < ends:
        time.sleep(1)
    assert not left, _told({name: {"the cache's copy": forms} for name, forms in left.items()})
    # The removal names the keys it deletes to the cache: no other command does.
    vault.commands = [c for c in vault.commands if not c.lstrip().lower().startswith((b'"del"', b'"hdel"'))]
    # Nor does an administrator's page name one that is still there.
    seen = SimpleNamespace(told=_the_administrators_pages(vault, admin), answers=[], mails=[])
    rest = _where(vault, seen, but=("database", "volume vault_pg_data"))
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
    for where, what in (("database", vault.database()), ("database's statistics", vault.statistics())):
        left = Search(vault.planted).found(what)
        assert not left, _told({n: {where: f} for n, f in left.items()})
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


@pytest.mark.parametrize("keeps", [False, True], ids=["as shipped", "no addresses"])
def test_the_administration_on_demand_goes_by_the_same(tmp_path, keeps):
    vault = Vault(tmp_path, "combined", KEEP_NO_ADDRESSES="false" if keeps is False else "true",
                  ADMIN_SURFACE="on_demand", ADMIN_ALLOWED_NETWORKS="gateway", ADMIN_API_PORT="8001")
    try:
        vault.up()
        started = run(["docker", "exec", "-u", "appuser", vault.container("api"), "python", "-m",
                       "app.core.host_operator", "admin-surface", "start", "--minutes", "20"], timeout=180)
        assert started.returncode == 0, (started.stdout or "")[-800:] + (started.stderr or "")[-800:]
        told = []
        # This host has an address on each of the container's two networks. The administration takes the one its
        # container's traffic leaves through ("gateway"), and answers the other as if it were not there.
        people = {place: Person(vault, "admin", place, told, port=8001) for place in ("directly", "the proxy")}
        ends = time.time() + 90
        while True:
            try:
                answers = {place: who.get("/users", (401, 403, 404, 503)).status_code for place, who in people.items()}
                if 503 not in answers.values():
                    break
            except requests.ConnectionError:
                answers = "nobody answers"
            assert time.time() < ends, (answers, vault.printed()["api"][-2000:])
            time.sleep(1)
        assert sorted(answers.values())[0] in (401, 403) and sorted(answers.values())[1] == 404, answers
        inside = next(place for place, status in answers.items() if status != 404)
        admin, outside = people.pop(inside), people.popitem()[1]
        for who in (admin, outside):
            who.keeps_a_page_open(taken=False)
        for header in (vault.proxied4, vault.proxied6):
            outside.http.headers["X-Forwarded-For"] = header
            outside.get("/users", 404)
            outside.keeps_a_page_open(taken=False)

        admin.post("/auth/login", {"username": "admin", "password": "wrong"}, 401)
        held = admin.post("/auth/login", {"username": "admin", "password": vault.admin_password}).json()
        admin.token = held["pre_auth_token"]
        seed = admin.post("/users/me/second-factor/totp/enroll", {"current_password": vault.admin_password}).json()
        admin.post("/users/me/second-factor/totp/confirm", {"code": "000000"}, (400, 401, 422))
        admin.post("/users/me/second-factor/totp/confirm", {"code": totp(seed["secret"])})
        admin.token = admin.post("/users/me/second-factor/recovery/acknowledge").json()["access_token"]
        # Setting the app up spent its code of this half minute: a step up asks for the next one.
        ada = {"username": "ada", "email": "ada@example.org", "password": PASSWORD, "role": "user"}
        made = admin.http.post(admin.base + "/users", timeout=60, json=ada,
                               headers={"Authorization": f"Bearer {admin.token}"})
        if made.status_code == 403 and "step_up" in made.text:
            step = admin.post("/auth/second-factor/step-up", {
                "action": made.json()["detail"]["action"], "method": "totp", "code": totp(seed["secret"], 1)}).json()
            made = admin.post("/users", ada, (200, 201), headers={"X-Second-Factor": step["receipt"]})
        assert made.status_code in (200, 201), (made.status_code, made.text[:400])

        # Wrong passwords given to the administration count for the web address and for SFTP: one key in all of them.
        guesser = Person(vault, "guesser", inside, told, port=8001)
        for n in range(12):
            guesser.signs_in("ada", f"guess-{n}", (401, 423, 429))
        Person(vault, "ada", inside, told).signs_in("ada", PASSWORD, (423, 429))
        assert Person(vault, "ada", inside, told).sftp("ada", PASSWORD) is None
        elsewhere = "directly" if inside == "the proxy" else "the proxy"
        assert Person(vault, "ada", elsewhere, told).sftp("ada", PASSWORD) is not None
        admin.keeps_a_page_open(taken=False)
        assert b"ws_connect" in b"".join(vault.commands), "nobody counted who opens a live connection"

        time.sleep(6)
        for page in ("/users", "/activity/events?limit=200", "/activity/export", "/activity/now", "/settings/recording",
                     "/api/security/alerts", "/audit/log?limit=200"):
            admin.get(page)
        said = vault.printed()["api"]
        assert b"Traceback" not in said, said[-3000:]
        # A start says which address "gateway" stands for in ADMIN_ALLOWED_NETWORKS. It is the vault's own network, said
        # before anybody came; here it is also the address one of the two people comes from.
        found = _where(vault, SimpleNamespace(told=told, answers=[], mails=[]),
                       without=f"the container's gateway ({vault.planted[inside]})".encode())
        if keeps:
            assert not found, _told(found)
        else:
            for place in (inside, elsewhere):
                kinds = {re.split(r"[ :]", where)[0] for where in found.get(place, {})}
                assert {"database", "log", "volume", "administrator's"} <= kinds, (place, sorted(found.get(place, {})))
    finally:
        vault.down()


# --------------------------------------------------------------------------- passkeys, in a browser

class AtLocalhost:
    """A port of this host's "localhost" that leads to the vault's web server. The vault sees the proxy's address, and
    believes the address the browser names."""

    def __init__(self):
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.url, self.to = f"http://localhost:{self.listener.getsockname()[1]}", None
        threading.Thread(target=self._take, daemon=True).start()

    def _take(self):
        while True:
            try:
                one, _ = self.listener.accept()
                other = socket.create_connection((self.to, 8000), 10)
            except OSError:
                if self.listener.fileno() < 0:
                    return
                one.close()
                continue
            other.settimeout(None)
            for pair in ((one, other), (other, one)):
                threading.Thread(target=self._carry, args=pair, daemon=True).start()

    @staticmethod
    def _carry(a, b):
        try:
            while data := a.recv(65536):
                b.sendall(data)
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def close(self):
        self.listener.close()


def _a_day_of_passkeys(vault, at, chromium, admin):
    """Two people, each in a browser of their own at another place. ada takes the offer, signs in with the passkey,
    renames it, and removes it; then tries it once more. bob is offered one too and wants none, and presses the button
    of the sign-in page with no passkey in his device."""
    from playwright.sync_api import expect
    from test_ui_passkey_offer import CARD, _comes, _sign_in, _take
    from test_ui_passkeys import NO_OFFER, _answer_prompt, _open_account, _sign_out

    opened = []

    def device(place):
        context = chromium.new_context(base_url=at.url, extra_http_headers={"X-Forwarded-For": vault.planted[place]})
        context.add_init_script(NO_OFFER)
        page = context.new_page()
        reader = context.new_cdp_session(page)
        reader.send("WebAuthn.enable")
        reader.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True,
            "isUserVerified": True, "automaticPresenceSimulation": True}})
        opened.append(context)
        return page

    people = {}
    for name in ("ada", "bob"):
        people[name] = {"_username": name, "_password": PASSWORD}
        admin.post("/users", {"username": name, "email": f"{name}@example.org", "password": PASSWORD, "role": "user"},
                   (200, 201))
    try:
        page = device("through a proxy, IPv4")
        _sign_in(page, people["ada"])
        _take(page)
        _sign_out(page)
        page.click("#passkey-sign-in-btn")
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        _open_account(page)
        row = page.locator("#us-passkeys-body .passkey-row")
        expect(row).to_have_count(1, timeout=10000)
        row.get_by_role("button", name="Rename").click()
        _answer_prompt(page, "My laptop")
        expect(row).to_contain_text("My laptop", timeout=10000)
        row.get_by_role("button", name="Remove").click()
        page.click("#confirm-modal-confirm-btn")
        page.click("#stepup-passkey-alone")                  # the passkey itself is the proof
        expect(row).to_have_count(0, timeout=10000)
        _sign_out(page)
        with page.expect_response(lambda r: r.request.method == "POST" and "passkey" in r.url and r.status >= 400,
                                  timeout=20000):
            page.click("#passkey-sign-in-btn")               # the device has it still, and the vault does not

        page = device("through a proxy, IPv6")
        _sign_in(page, people["bob"])
        _comes(page)
        page.click("#passkey-offer-never")
        expect(page.locator(CARD)).to_be_hidden()
        _sign_out(page)
    finally:
        for context in opened:
            context.close()


@pytest.mark.parametrize("keeps", [False, True], ids=["as shipped", "no addresses"])
def test_a_day_of_passkeys_in_a_browser_leaves_no_address(tmp_path, playwright, keeps):
    at = AtLocalhost()
    vault = Vault(tmp_path, "split", KEEP_NO_ADDRESSES="true" if keeps else "false", PASSKEY_OFFER="true",
                  ALLOWED_HOSTS=f"{at.url},http://{HOST}")
    chromium = playwright.chromium.launch()
    try:
        vault.up()
        at.to = f"{vault.inside}.10"
        admin = Person(vault, "admin", "the proxy", [])
        admin.signs_in("admin", vault.admin_password)
        _a_day_of_passkeys(vault, at, chromium, admin)
        rows = vault.psql("SELECT action FROM audit_logs WHERE username = 'ada' OR concat(details) LIKE '%passkey%' "
                          "ORDER BY timestamp").splitlines()
        assert [r for r in rows if "passkey" in r or "login" in r] == [
            "login_success", "passkey_registered", "login_success", "passkey_renamed", "passkey_removed",
            "login_failure"], rows
        seen = SimpleNamespace(told=[], answers=[], mails=json.loads(vault.inside_the_web_server(MAILS)))
        for page in ("/users", "/activity/events?limit=200", "/activity/export?format=ndjson", "/audit/log?limit=200"):
            admin.read = seen.told
            admin.get(page)
        assert b"Traceback" not in vault.printed()["api"]
        found = _where(vault, seen)
        if keeps:
            assert not found, _told(found)
        else:
            for place in ("through a proxy, IPv4", "through a proxy, IPv6"):
                kinds = {re.split(r"[ :]", where)[0] for where in found.get(place, {})}
                assert {"database", "cache's", "volume", "administrator's"} <= kinds, (
                    place, sorted(found.get(place, {})))
    finally:
        chromium.close()
        at.close()
        vault.down()
