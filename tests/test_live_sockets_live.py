"""Many live sockets on a running stack: one web process holds them on one Redis subscription.

160 real WebSocket clients sign in to /ws/monitor with real sessions (20 people, 8 sockets each: an account holds at
most SOCKETS_PER_ACCOUNT in one process), more than the 100 connections of the Redis pool each socket once took one
of. Then, over more than a minute:

- every socket is accepted (its "connected" frame) and stays open;
- the web process says it holds them all (its monitoring metrics), and Redis says the process holds one subscription:
  PUBSUB NUMSUB of each channel is one, and CLIENT LIST shows one client in subscribe mode from the web container;
- a note sent to one person reaches each of that person's sockets as a notification frame, and no other socket;
- one person signs out: that person's sockets are closed at the next session check (CHECK_SECONDS), and nobody
  else's;
- the web process's thread count, read from /proc in its container, stays flat while the sockets are held: no
  thread for each socket (a bounded pool kept busy would not show here).

The numbers (opening times, delivery, the close after the sign-out, threads, Redis clients) are printed under
"[many sockets]".

Opt-in (VAULT_LIVE_SOCKETS_TEST=1): it signs in twenty accounts and holds 160 sockets on the stack for a minute and
a half. The scenarios job of .github/workflows/tests.yml runs it. It needs the containers' names
(VAULT_API_CONTAINER, VAULT_REDIS_CONTAINER) and docker.
"""
import asyncio
import json
import os
import re
import statistics
import subprocess
import time

import pytest

from _async_run import run_coroutine
from conftest import BASE_URL, ApiClient, configured_int_setting, personal, unique

_API_CONTAINER = os.environ.get("VAULT_API_CONTAINER", "vault-api")
_REDIS_CONTAINER = os.environ.get("VAULT_REDIS_CONTAINER", "vault-redis")

pytestmark = [
    pytest.mark.websocket,
    pytest.mark.slow,
    pytest.mark.timeout(600),
    pytest.mark.skipif(
        os.environ.get("VAULT_LIVE_SOCKETS_TEST") not in ("1", "true", "yes"),
        reason="opt-in: set VAULT_LIVE_SOCKETS_TEST=1 to hold 160 live sockets on the stack for a minute and a half "
               "(it signs in twenty accounts and reads the web container and Redis via docker)",
    ),
]

PEOPLE = 20
PER_PERSON = 8
HOLD_SECONDS = 75
# Seconds after the last socket opened from which the thread count is read as settled: idle pool threads end within
# about ten.
SETTLED_AFTER = 25
# The Redis pool each socket took a connection from before one subscription served them all.
OLD_POOL = 100


def _docker(*args, timeout=30):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _ws_url():
    return BASE_URL.replace("http://", "ws://").replace("https://", "wss://") + "/ws/monitor"


def web_threads(container=_API_CONTAINER):
    """{pid: threads} of each web server process in the container, read from /proc."""
    # Started as python by the split deployment, and by its full path where run_combined.py starts it.
    script = ('for p in /proc/[0-9]*; do c=$(tr "\\000" " " < $p/cmdline 2>/dev/null); '
              'case "${c%% *}" in python*|*/python*) ;; *) continue;; esac; '
              'case "$c" in *app.api.api_server*) echo "$(basename $p) $(grep ^Threads: $p/status)";; esac; done')
    out = _docker("exec", container, "sh", "-c", script)
    assert out.returncode == 0, out.stderr
    found = {}
    for line in out.stdout.splitlines():
        m = re.match(r"(\d+) Threads:\s+(\d+)", line.strip())
        if m:
            found[int(m.group(1))] = int(m.group(2))
    assert found, f"no web server process found in {container}: {out.stdout!r}"
    return found


def redis_cli(*args):
    out = _docker("exec", _REDIS_CONTAINER, "redis-cli", *args)
    if "NOAUTH" in (out.stdout or "") + (out.stderr or ""):
        pytest.skip("Redis asks for a password here; this check reads it with redis-cli unauthenticated")
    assert out.returncode == 0, out.stderr
    return out.stdout


def numsub(channels):
    """PUBSUB NUMSUB of each channel: how many connections subscribe to it, over the whole deployment."""
    words = redis_cli("PUBSUB", "NUMSUB", *channels).split()
    return {words[i]: int(words[i + 1]) for i in range(0, len(words), 2)}


def subscribers_from(addresses):
    """The Redis clients in subscribe mode (sub or psub above zero) connected from ``addresses``."""
    found = []
    for line in redis_cli("CLIENT", "LIST").splitlines():
        fields = dict(part.split("=", 1) for part in line.split() if "=" in part)
        host = fields.get("addr", "").rsplit(":", 1)[0]
        if host in addresses and (int(fields.get("sub", 0)) > 0 or int(fields.get("psub", 0)) > 0):
            found.append(fields)
    return found


def container_addresses(container):
    out = _docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", container)
    assert out.returncode == 0, out.stderr
    return set(out.stdout.split())


def live_metrics(admin):
    r = admin.get("/api/monitoring/metrics")
    r.raise_for_status()
    body = r.json()
    return {k: body.get(k) for k in ("liveSockets", "liveSocketsReceiving", "liveFeed")}


class _Socket:
    def __init__(self, person, number):
        self.person = person
        self.number = number
        self.frames = []          # (when, frame)
        self.connected_at = None
        self.opened_in = None
        self.closed_at = None
        self.close_code = None


async def _open(sock, token, gate, opened):
    """Open one socket and sign it in; it goes into ``opened`` as soon as it is connected, to be closed whatever
    happens next."""
    from websockets.asyncio.client import connect
    async with gate:
        started = time.monotonic()
        ws = await connect(_ws_url(), open_timeout=30, max_size=2 ** 20)
        opened.append(ws)
        await ws.send(json.dumps({"type": "auth", "token": token}))
        while sock.connected_at is None:
            frame = json.loads(await asyncio.wait_for(ws.recv(), 30))
            sock.frames.append((time.time(), frame))
            if frame.get("type") == "connected":
                sock.connected_at = time.time()
                sock.opened_in = time.monotonic() - started
            elif frame.get("type") == "error":
                raise AssertionError(f"socket {sock.number} of person {sock.person} refused: {frame}")
        return ws


async def _read(sock, ws):
    from websockets.exceptions import ConnectionClosed
    try:
        async for message in ws:
            sock.frames.append((time.time(), json.loads(message)))
    except ConnectionClosed:
        pass
    sock.closed_at = time.time()
    sock.close_code = ws.close_code


@pytest.fixture
def people(admin):
    made = []
    try:
        for _ in range(PEOPLE):
            user = admin.create_user(username=unique("sockets"), role="user")
            made.append(user)
            client = ApiClient()
            client.login(user["_username"], user["_password"])
            user["_client"] = client
        yield made
    finally:
        for user in made:
            try:
                admin.delete_user(user["id"])
            except Exception as e:  # noqa: BLE001 -- the other accounts are still deleted
                print(f"could not delete a test account: {type(e).__name__}")


def test_many_sockets_share_one_subscription_and_stay_open(people, admin):
    from app.core.live_feed import CHECK_SECONDS
    from app.core.monitor_feed import SOCKETS_PER_ACCOUNT
    from app.core.socket_frames import CHANNELS
    assert PER_PERSON <= SOCKETS_PER_ACCOUNT and PEOPLE * PER_PERSON >= 150 > OLD_POOL
    if _docker("version").returncode != 0:
        pytest.skip("docker not available")
    for name in (_API_CONTAINER, _REDIS_CONTAINER):
        if _docker("inspect", name).returncode != 0:
            pytest.skip(f"container {name!r} not found")

    api_addresses = container_addresses(_API_CONTAINER)
    threads_before = web_threads()
    assert len(threads_before) == 1, f"one web process expected in {_API_CONTAINER}: {threads_before}"
    numsub_before = numsub(CHANNELS)
    receiver, leaver = people[0], people[1]
    readings = []                  # (seconds since all open, threads, metrics, numsub, subscriber clients)
    sockets = [_Socket(p, n) for p in range(PEOPLE) for n in range(PER_PERSON)]
    events = {}

    def reading(since):
        return (round(time.time() - since, 1), sum(web_threads().values()), live_metrics(admin), numsub(CHANNELS),
                len(subscribers_from(api_addresses)))

    def send_note():
        note = admin.post("/notes", json={"title": unique("ManySocketsNote"), "body": "for one person"})
        note.raise_for_status()
        admin.post(f"/notes/{note.json()['id']}/send",
                   json={"recipient_user_id": receiver["id"]}).raise_for_status()

    def sign_out():
        r = leaver["_client"].post("/api/logout")
        assert r.status_code in (200, 204), r.text

    # The sockets come from one address here, and the server lets one address open RATE_LIMIT_WS_CONNECT of them in
    # each RATE_LIMIT_WS_CONNECT_WINDOW seconds (app/core/websocket_guard.py): they are opened in batches under it,
    # the first a window after the start, so that sockets an earlier test opened from here no longer count.
    limit = configured_int_setting("RATE_LIMIT_WS_CONNECT", container=_API_CONTAINER)
    window = configured_int_setting("RATE_LIMIT_WS_CONNECT_WINDOW", container=_API_CONTAINER) or 60
    limit = 120 if limit is None else limit
    batch = len(sockets) if limit <= 0 else max(1, limit - 10)

    async def scenario():
        gate = asyncio.Semaphore(20)
        await asyncio.sleep(window + 1)
        started = time.monotonic()
        handles, opened, readers = [], [], []
        try:
            for at in range(0, len(sockets), batch):
                if at:
                    await asyncio.sleep(max(0.0, started + (at // batch) * (window + 1) - time.monotonic()))
                done = await asyncio.gather(*(_open(s, people[s.person]["_client"].token, gate, opened)
                                              for s in sockets[at:at + batch]), return_exceptions=True)
                failed = [d for d in done if isinstance(d, BaseException)]
                if failed:
                    raise failed[0]
                handles += done
            events["opened_in"] = time.monotonic() - started
            readers = [asyncio.create_task(_read(s, ws)) for s, ws in zip(sockets, handles)]
            all_open = time.time()
            events["all_open"] = all_open
            readings.append(await asyncio.to_thread(reading, all_open))
            await asyncio.sleep(5)
            events["note_sent"] = time.time()
            await asyncio.to_thread(send_note)
            await asyncio.sleep(5)
            readings.append(await asyncio.to_thread(reading, all_open))
            events["signed_out"] = time.time()
            await asyncio.to_thread(sign_out)
            while time.time() < all_open + HOLD_SECONDS:
                await asyncio.sleep(10)
                readings.append(await asyncio.to_thread(reading, all_open))
        finally:
            # Every socket opened is closed, each on its own, whatever happened above.
            await asyncio.gather(*(ws.close() for ws in opened), return_exceptions=True)
            await asyncio.gather(*readers, return_exceptions=True)

    run_coroutine(scenario(), timeout=HOLD_SECONDS + 240 + window)
    threads_after = sum(web_threads().values())

    # Every socket was accepted.
    assert all(s.connected_at for s in sockets)
    # The web process held them all, on one subscription: its own count, and Redis' view of its connections. With the
    # administration on an address of its own the count asked for is that process's, which holds none of these.
    first = readings[0]
    if not personal():
        assert first[2]["liveSockets"] >= len(sockets) and first[2]["liveFeed"] == "subscribed", first
    for at, threads, metrics, subs, clients in readings:
        assert subs == {c: 1 for c in CHANNELS}, (at, subs, numsub_before)
        assert clients == 1, (at, clients)
    # The note reached each of the receiver's sockets, once, and no other socket.
    noted = {}
    for s in sockets:
        got = [(at, f) for at, f in s.frames if isinstance(f.get("event"), dict)
               and f["event"].get("type") == "notification"]
        noted[(s.person, s.number)] = got
    for s in sockets:
        got = noted[(s.person, s.number)]
        if s.person == 0:
            assert len(got) == 1 and str(got[0][1]["event"]["owner_user_id"]) == str(receiver["id"]), (s.number, got)
        else:
            assert not got, (s.person, s.number, got)
    delivery = [noted[(0, n)][0][0] - events["note_sent"] for n in range(PER_PERSON)]
    # The leaver's sockets closed at the next session check; nobody else's closed before the end.
    leaver_closes = [s.closed_at - events["signed_out"] for s in sockets if s.person == 1]
    assert all(0 <= c <= CHECK_SECONDS + 3 for c in leaver_closes), leaver_closes
    # With the code that makes the page ask why and sign out at once (app/core/live_feed.py).
    assert all(s.close_code == 4401 for s in sockets if s.person == 1)
    ended = min(s.closed_at for s in sockets if s.person != 1)
    assert ended >= events["all_open"] + HOLD_SECONDS, ended - events["all_open"]
    # Opening the sockets cost the servers' thread pools some threads for their checks (the handshake's, in the
    # loop's default pool, and the requests' own), never one for each socket; the requests' idle threads end again.
    # Once settled the count stays flat while the sockets are held (each reading, at its own moment). This shows no
    # thread is kept for each socket; it cannot show that a pool's threads are idle: the loop's default pool keeps
    # its threads (at most min(32, CPUs + 4)) once made, busy or not.
    held = [threads for _, threads, *_ in readings]
    settled = [threads for at, threads, *_ in readings if at >= SETTLED_AFTER]
    assert max(held) - sum(threads_before.values()) <= 40, (threads_before, held)
    assert len(settled) >= 4 and max(settled) - min(settled) <= 1, held

    opened = sorted(s.opened_in for s in sockets)
    print(f"[many sockets] {len(sockets)} sockets ({PEOPLE} people x {PER_PERSON}) opened in "
          f"{events['opened_in']:.1f} s; each in median {statistics.median(opened):.2f} s, "
          f"p95 {opened[int(len(opened) * 0.95)]:.2f} s, max {opened[-1]:.2f} s")
    print(f"[many sockets] held {HOLD_SECONDS} s; the web process reported {first[2]}; Redis NUMSUB before "
          f"{numsub_before}, held {readings[-1][3]}; subscribe-mode clients from the web container {readings[-1][4]}")
    print(f"[many sockets] note delivered to the receiver's {PER_PERSON} sockets in "
          f"{min(delivery):.2f}-{max(delivery):.2f} s; the leaver's {PER_PERSON} sockets closed "
          f"{min(leaver_closes):.2f}-{max(leaver_closes):.2f} s after the sign-out (check every {CHECK_SECONDS:.0f} s)")
    print(f"[many sockets] web process threads: before {sum(threads_before.values())}, held {held}, "
          f"after closing {threads_after}")
