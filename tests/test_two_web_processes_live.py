"""Two web processes on one database and one Redis: a second web container beside the running one.

The release runs one web process; this checks what a second one, from the same image with the same environment and
volumes, on a port of its own, shares with the first and what it does once only:

- the start's database work runs in one process: both containers are started at the same moment; exactly one logs
  "Database initialized", the other logs that another process did the start's work for this version, and the
  schema-ready mark (system_settings 'schema_ready') moves on by exactly one;
- a general setting saved through one process is read through the other at its next request (the process's copy is
  checked against the row's stamp at every transaction: app/core/settings_store.py), both ways;
- a live frame published by one process reaches a socket held by the other: a note sent through the first reaches a
  socket open on the second, and one open on the first, and Redis shows one subscription per process.

What it does not show: the background loops' passes (each pass takes a turn of its own, app/core/one_at_a_time.py,
and leaves nothing here to read), and anything about a load balancer in front of two processes.

Opt-in (VAULT_TWO_WEB_PROCESSES_TEST=1): it stops and starts the web container and makes a second container named
after it (VAULT_API_CONTAINER plus "-second"), which it removes at the end, with docker.
"""
import json
import os
import subprocess
import tempfile
import time

import pytest
import requests

from _async_run import run_coroutine
from conftest import BASE_URL, ApiClient, unique

_API_CONTAINER = os.environ.get("VAULT_API_CONTAINER", "vault-api")
_REDIS_CONTAINER = os.environ.get("VAULT_REDIS_CONTAINER", "vault-redis")
_DB_CONTAINER = os.environ.get("VAULT_DB_CONTAINER", "vault-db")
_SECOND = f"{_API_CONTAINER}-second"

pytestmark = [
    pytest.mark.disruptive,
    pytest.mark.websocket,
    pytest.mark.slow,
    pytest.mark.timeout(600),
    pytest.mark.skipif(
        os.environ.get("VAULT_TWO_WEB_PROCESSES_TEST") not in ("1", "true", "yes"),
        reason="opt-in: set VAULT_TWO_WEB_PROCESSES_TEST=1 to run a second web container beside the stack's (it "
               "stops and starts the web container and makes and removes a second one via docker)",
    ),
]

_DID_THE_WORK = "Database initialized"
_SKIPPED_THE_WORK = "was done by another process"


def _docker(*args, timeout=60):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _mark():
    """The schema-ready mark as the database holds it."""
    out = _docker("exec", _DB_CONTAINER, "psql", "-U", "sftp_user", "-d", "sftp_db", "-Atc",
                  "SELECT value FROM system_settings WHERE key = 'schema_ready'")
    assert out.returncode == 0, out.stderr
    value = json.loads(out.stdout.strip())
    return json.loads(value) if isinstance(value, str) else value


def _healthy(url, seconds=180):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            if requests.get(f"{url}/health", timeout=3).status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(1)
    return False


def _logs(container, since):
    out = _docker("logs", "--since", f"{since:.3f}", container)
    return (out.stdout or "") + (out.stderr or "")


def _create_second():
    """A second web container: the running one's image, environment, volumes, network and hardening, its own name and
    a port of its own on the loopback. Returns its address."""
    info = json.loads(_docker("inspect", _API_CONTAINER).stdout)[0]
    config, host = info["Config"], info["HostConfig"]
    mounts = [f"{m['Name']}:{m['Destination']}" for m in info["Mounts"] if m.get("Type") == "volume"]
    networks = list(info["NetworkSettings"]["Networks"])
    _docker("rm", "-f", _SECOND)
    # The environment goes through a file readable by this user alone, removed at once: not on a command line.
    with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False, encoding="utf-8") as env:
        env.write("".join(f"{line}\n" for line in config["Env"]))
    try:
        argv = ["create", "--name", _SECOND, "--env-file", env.name, "--network", networks[0],
                "-p", "127.0.0.1::8000", "--read-only", "--tmpfs", "/tmp:mode=1777", "--tmpfs", "/app/certs:mode=1777",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true"]
        for cap in host.get("CapAdd") or []:
            argv += ["--cap-add", cap]
        for mount in mounts:
            argv += ["-v", mount]
        made = _docker(*argv, config["Image"], *config["Cmd"])
        assert made.returncode == 0, made.stderr
    finally:
        os.unlink(env.name)


def _second_url():
    port = _docker("port", _SECOND, "8000/tcp").stdout.split("\n")[0].rsplit(":", 1)[-1].strip()
    return f"http://127.0.0.1:{port}"


@pytest.fixture
def two_processes():
    """Both web containers, started at the same moment. Yields (the mark before, the moment they started, the second
    one's address). The second container is removed at the end, and the first is left running."""
    if _docker("version").returncode != 0:
        pytest.skip("docker not available")
    for name in (_API_CONTAINER, _REDIS_CONTAINER, _DB_CONTAINER):
        if _docker("inspect", name).returncode != 0:
            pytest.skip(f"container {name!r} not found")
    try:
        _create_second()
        stopped = _docker("stop", "-t", "10", _API_CONTAINER, timeout=90)
        assert stopped.returncode == 0, stopped.stderr
        before = _mark()
        started_at = time.time()
        starts = [subprocess.Popen(["docker", "start", name], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                  for name in (_API_CONTAINER, _SECOND)]
        for start in starts:
            assert start.wait(timeout=90) == 0, start.stderr.read()
        second = _second_url()
        assert _healthy(BASE_URL) and _healthy(second), "a web process did not come up"
        yield before, started_at, second
    finally:
        _docker("rm", "-f", _SECOND)
        _docker("start", _API_CONTAINER)
        _healthy(BASE_URL)


def _settings_read(client, key):
    r = client.get("/settings")
    r.raise_for_status()
    return r.json().get(key)


def test_two_web_processes_share_the_start_settings_and_frames(two_processes, admin):
    from app.core.socket_frames import CHANNELS
    before, started_at, second_url = two_processes

    # The start's work: one process did it, the other waited its turn and skipped it, and the mark moved on once.
    deadline = time.time() + 90
    while True:
        first_log, second_log = _logs(_API_CONTAINER, started_at - 1), _logs(_SECOND, started_at - 1)
        said = [(_DID_THE_WORK in log, _SKIPPED_THE_WORK in log) for log in (first_log, second_log)]
        if sum(a + b for a, b in said) >= 2 or time.time() > deadline:
            break
        time.sleep(2)
    assert sorted(said) == [(False, True), (True, False)], said
    after = _mark()
    assert after["version"] == before["version"] and int(after["seq"]) == int(before["seq"]) + 1, (before, after)

    first = ApiClient(BASE_URL)
    first.login(admin._credentials[0], admin._credentials[1])
    other = ApiClient(second_url)
    other.login(admin._credentials[0], admin._credentials[1])

    # A general setting saved through one process is read through the other at its next request, both ways.
    key = "zk_idle_lock_minutes"
    original = _settings_read(first, key)
    try:
        for saver, reader in ((first, other), (other, first)):
            assert _settings_read(reader, key) == _settings_read(saver, key)     # the reader holds its copy
            wanted = (int(_settings_read(saver, key) or 0) % 50) + 7
            saved = saver.put("/settings", json={key: wanted})
            assert saved.status_code == 200, saved.text
            assert _settings_read(reader, key) == wanted, (saver.base_url, reader.base_url, wanted)
    finally:
        first.put("/settings", json={key: original or 0})

    # A frame published by one process reaches sockets held by each.
    person = admin.create_user(username=unique("twoweb"), role="user")
    try:
        own = ApiClient(BASE_URL)
        own.login(person["_username"], person["_password"])
        frames = run_coroutine(_note_reaches_both(second_url, own.token, first, person["id"]), timeout=120)
        subscribers = frames.pop("_numsub")
        for where, got in frames.items():
            notes = [f for f in got if isinstance(f.get("event"), dict) and f["event"].get("type") == "notification"]
            assert len(notes) == 1 and str(notes[0]["event"]["owner_user_id"]) == str(person["id"]), (where, got)
    finally:
        admin.delete_user(person["id"])
    assert subscribers == {c: 2 for c in CHANNELS}, subscribers
    print(f"[two web processes] start: {said}; mark {before} -> {after}; NUMSUB with a socket on each {subscribers}")


async def _note_reaches_both(second_url, token, sender, recipient_id):
    import asyncio
    from websockets.asyncio.client import connect
    from app.core.socket_frames import CHANNELS
    got = {}
    sockets = {}
    for where, url in (("first", BASE_URL), ("second", second_url)):
        ws = await connect(url.replace("http://", "ws://") + "/ws/monitor", open_timeout=30)
        await ws.send(json.dumps({"type": "auth", "token": token}))
        first_frame = json.loads(await asyncio.wait_for(ws.recv(), 30))
        assert first_frame.get("type") == "connected", (where, first_frame)
        sockets[where], got[where] = ws, []
    try:
        out = await asyncio.to_thread(_docker, "exec", _REDIS_CONTAINER, "redis-cli", "PUBSUB", "NUMSUB", *CHANNELS)
        words = out.stdout.split()
        got["_numsub"] = {words[i]: int(words[i + 1]) for i in range(0, len(words), 2)}

        def send():
            note = sender.post("/notes", json={"title": unique("TwoWebNote"), "body": "to both processes"})
            note.raise_for_status()
            sender.post(f"/notes/{note.json()['id']}/send",
                        json={"recipient_user_id": recipient_id}).raise_for_status()
        await asyncio.to_thread(send)
        deadline = time.monotonic() + 10

        async def read(where, ws):
            while time.monotonic() < deadline:
                try:
                    got[where].append(json.loads(await asyncio.wait_for(ws.recv(), deadline - time.monotonic())))
                except asyncio.TimeoutError:
                    return
        await asyncio.gather(*(read(where, ws) for where, ws in sockets.items()))
    finally:
        for ws in sockets.values():
            await ws.close()
    return got
