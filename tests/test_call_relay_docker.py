"""The call relay's own configuration (deploy/docker-compose.call-relay.yml) in its pinned image, asked over the network
with a TURN client (tests/_turn_client.py): what tests/test_call_relay_config.py reads in the file, the relay itself
answers here.

The relay runs as the compose file runs it (its image, its script, its user, read-only, its capabilities), with its
environment's defaults, on a network of the test's own instead of the host's. Its peers must be public addresses (it
refuses every private, shared and documentation range), so the network is a /29 of public IPv4 addresses (and a /64
of IPv6 ones where Docker gives IPv6), which exists for the test's few seconds and whose traffic never leaves this
host. The test process is both the relay's client and its peer, on the network's gateway address.

Each container and the network carry RELAY_TEST_PREFIX (``vault-relay-test`` by default) and a random part, and are
removed by name in ``finally``.
"""
from __future__ import annotations

import importlib.util
import ipaddress
import os
import random
import re
import secrets
import shutil
import socket
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

from _throwaway_stack import run
from _turn_client import TurnClient, rest_credential

pytestmark = [pytest.mark.unit, pytest.mark.docker, pytest.mark.timeout(300)]

ROOT = Path(__file__).resolve().parents[1]
RELAY_FILE = ROOT / "deploy" / "docker-compose.call-relay.yml"
PREFIX = os.environ.get("RELAY_TEST_PREFIX", "vault-relay-test")
PORT = 3478

_spec = importlib.util.spec_from_file_location("dockvault_relay_docker_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)


def _service():
    import yaml
    return yaml.safe_load(RELAY_FILE.read_text(encoding="utf-8"))["services"]["call-relay"]


def _defaults(service) -> dict:
    """The relay's environment as Compose fills it from an empty .env: each ${NAME:-default} at its default."""
    out = {}
    for name, value in service["environment"].items():
        found = re.fullmatch(r"\$\{(\w+):-(.*)\}", str(value))
        out[name] = found.group(2) if found else ""
    return out


@pytest.fixture(scope="module")
def network():
    if shutil.which("docker") is None or run(["docker", "info"], timeout=60).returncode != 0:
        pytest.skip("needs Docker")
    name = f"{PREFIX}-{secrets.token_hex(3)}"
    made = None
    try:
        for _try in range(6):
            v4 = ipaddress.ip_network(f"11.{random.randint(1, 254)}.{random.randint(0, 255)}."
                                      f"{8 * random.randint(0, 31)}/29")
            v6 = ipaddress.ip_network(f"3ffe:ffff:{random.randint(1, 0xffff):x}::/64")
            for args in (["--ipv6", "--subnet", str(v4), "--subnet", str(v6)], ["--subnet", str(v4)]):
                if run(["docker", "network", "create", *args, name], timeout=60).returncode == 0:
                    made = (v4, v6 if "--ipv6" in args else None)
                    break
            if made:
                break
        if not made:
            pytest.skip("could not make a test network")
        v4, v6 = made
        gateway = str(v4.network_address + 1)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind((gateway, 0))
        except OSError:
            pytest.skip("this process cannot use the test network's gateway (Docker runs elsewhere)")
        yield {"name": name, "v4": v4, "v6": v6, "gateway": gateway,
               "gateway6": str(v6.network_address + 1) if v6 else None,
               "relay": str(v4.network_address + 2), "relay6": str(v6.network_address + 2) if v6 else None}
    finally:
        if made:
            run(["docker", "network", "rm", name], timeout=60)
            assert run(["docker", "network", "inspect", name], timeout=60).returncode != 0, "network left behind"


@contextmanager
def relay(network, attach=None, **env):
    """The relay as the compose file starts it, with ``env`` over its defaults; yields (secret, logs()). ``attach``
    (a network's name, an address on it) gives it a second network before it starts, one with no route out."""
    service = _service()
    secret = secrets.token_hex(32)
    values = {**_defaults(service), "CALL_TURN_SECRET": secret, "CALL_RELAY_HOST": "relay.test",
              "CALL_RELAY_MIN_PORT": "49160", "CALL_RELAY_MAX_PORT": "49199", **env}
    name = f"{PREFIX}-{secrets.token_hex(3)}"
    args = ["docker", "create"] if attach else ["docker", "run", "-d"]
    args += ["--name", name, "--network", network["name"], "--ip", network["relay"],
             "--user", service["user"], "--cap-drop", "ALL"]
    if network["v6"]:
        args += ["--ip6", network["relay6"]]
    if service.get("read_only"):
        args.append("--read-only")
    for mount in service.get("tmpfs", []):
        args += ["--tmpfs", mount]
    for cap in service.get("cap_add", []):
        args += ["--cap-add", cap]
    for opt in service.get("security_opt", []):
        args += ["--security-opt", opt]
    for key, value in values.items():
        args += ["-e", f"{key}={value}"]
    entry = service["entrypoint"]
    args += ["--entrypoint", entry[0], service["image"], *entry[1:], service["command"][0].replace("$$", "$")]
    try:
        started = run(args, timeout=300)
        assert started.returncode == 0, started.stderr[-800:]
        if attach:
            joined = run(["docker", "network", "connect", "--ip", attach[1], attach[0], name], timeout=60)
            assert joined.returncode == 0, joined.stderr[-800:]
            started = run(["docker", "start", name], timeout=120)
            assert started.returncode == 0, started.stderr[-800:]

        def logs():
            out = run(["docker", "logs", name], timeout=60)
            return out.stdout + out.stderr

        logs.container = name

        name_ = f"{int(time.time()) + 3600}:readiness"
        deadline = time.monotonic() + 30
        while True:
            try:
                with TurnClient(network["relay"], PORT, name_, rest_credential(secret, name_), timeout=1) as c:
                    if c.allocate().ok:
                        c.refresh(0)
                        break
            except TimeoutError:
                pass
            assert time.monotonic() < deadline, "the relay did not answer: " + logs()[-1500:]
            time.sleep(0.5)
        yield secret, logs
    finally:
        run(["docker", "rm", "-f", name], timeout=60)
        assert run(["docker", "inspect", name], timeout=60).returncode != 0, "relay container left behind"


def _client(network, secret, who=None, v6=False):
    """A client under a name of its own unless ``who`` names one (the relay's quota is per name, and an allocation
    freed is counted free a moment later)."""
    name = f"{int(time.time()) + 3600}:{who or secrets.token_hex(6)}"
    server = network["relay6"] if v6 else network["relay"]
    return TurnClient(server, PORT, name, rest_credential(secret, name))


def _delivered(network, secret, peer, *, v6=False) -> bool:
    """Whether a packet sent through a fresh allocation reaches ``peer`` (a socket of this process), from the
    allocation's relayed address."""
    family = socket.AF_INET6 if v6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as listener, _client(network, secret, v6=v6) as c:
        listener.bind((peer, 0))
        listener.settimeout(3)
        allocated = c.allocate(ipv6=v6)
        assert allocated.ok, allocated
        if not c.permit(peer).ok:
            return False
        payload = secrets.token_bytes(16)
        c.send(peer, listener.getsockname()[1], payload)
        data, source = listener.recvfrom(2048)
        assert (data, source[0], source[1]) == (payload, *allocated.relayed)
        c.refresh(0)
        return True


def _refused(network, secret, peer, *, v6=False) -> bool:
    with _client(network, secret, v6=v6) as c:
        allocated = c.allocate(ipv6=v6)
        assert allocated.ok, allocated
        answer = c.permit(peer)
        c.refresh(0)
        return answer.code == 403


# 0.0.0.0 and :: are refused by coturn itself, and no line of the file can refuse them instead (coturn reads a deny
# line naming either as every address): a packet sent to either reaches this host, so an image that stopped refusing
# them would open the host's own UDP services to every credential, and fails here.
IPV4_REFUSED = ("0.0.0.0", "10.0.0.4", "172.16.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
                "0.0.0.1", "192.0.2.1", "198.18.0.1", "224.0.0.1")
IPV6_REFUSED = ("::", "::1", "fd00::1", "fe80::1", "2001:db8::1", "64:ff9b::808:808")


def _tcp_ports_listening(container) -> set:
    """The TCP ports the relay's container listens on, read from the kernel's tables inside it, less Docker's own
    resolver of the test's network (127.0.0.11, on a port of its choosing, in every container of such a network)."""
    ports = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        out = run(["docker", "exec", container, "cat", table], timeout=60)
        for row in out.stdout.splitlines()[1:]:
            fields = row.split()
            if len(fields) > 3 and fields[3] == "0A" and not fields[1].startswith("0B00007F:"):   # LISTEN
                ports.add(int(fields[1].rsplit(":", 1)[1], 16))
    return ports


def _udp_ports_bound(container, relay_range=(49160, 49199)) -> set:
    """The UDP ports the relay's container has a socket bound on and open to any sender (not connected), read from
    the kernel's tables inside it, less Docker's resolver (as for TCP) and the ports of the range it relays from (an
    allocation's, the readiness check's one freed a moment ago among them)."""
    ports = set()
    for table in ("/proc/net/udp", "/proc/net/udp6"):
        out = run(["docker", "exec", container, "cat", table], timeout=60)
        assert out.returncode == 0, out.stderr
        for row in out.stdout.splitlines()[1:]:
            fields = row.split()
            if len(fields) > 3 and fields[3] == "07" and not fields[1].startswith("0B00007F:"):   # unconnected
                port = int(fields[1].rsplit(":", 1)[1], 16)
                if not relay_range[0] <= port <= relay_range[1]:
                    ports.add(port)
    return ports


def test_the_relay_relays_to_a_public_peer_of_either_family_and_refuses_private_ones(network):
    print("the test network has IPv6:", bool(network["v6"]))
    with relay(network) as (secret, logs):
        # Over UDP, its own port and no other: no DTLS on 5349. This coturn opens DTLS listeners only when told to
        # (dtls), which the file never says, so a line that ever did would show here (as no-tls keeps TLS off, below).
        assert _udp_ports_bound(logs.container) == {PORT}
        assert _delivered(network, secret, network["gateway"]), logs()[-1500:]
        # Its own port and nothing else (no console on 5766), and no database file: the shared secret is all it
        # authenticates with, so it opens none.
        assert _tcp_ports_listening(logs.container) == {PORT}
        kept = run(["docker", "exec", logs.container, "ls", "-A", "/var/lib/coturn"], timeout=60)
        assert kept.returncode == 0 and kept.stdout.strip() == "", kept.stdout + kept.stderr
        for peer in (*IPV4_REFUSED, network["relay"]):
            assert _refused(network, secret, peer), peer
        if network["v6"]:
            assert _delivered(network, secret, network["gateway6"], v6=True), logs()[-1500:]
            for peer in (*IPV6_REFUSED, network["relay6"]):
                assert _refused(network, secret, peer, v6=True), peer
        assert _allocated_from_a_port_just_freed(network, secret), logs()[-1500:]


def _allocated_from_a_port_just_freed(network, secret) -> bool:
    """Whether a client given the port of an allocation freed a moment ago is allocated: from another port when the
    relay refused that one 437, which it does for about a second after the allocation ends (the client then starts
    again once from a new socket, TurnClient.allocate, as a browser does); from the port itself when that second was
    over by the time it asked, as on a busy machine. The system gives a closed socket's port out again at random, so
    the refused peers above, each from a new client, meet this now and then."""
    with _client(network, secret) as first:
        assert first.allocate().ok
        port = first.sock.getsockname()[1]
        assert first.refresh(0).ok
    with _client(network, secret) as second:
        second.sock.bind(("0.0.0.0", port))
        allocated = second.allocate()
        return allocated.ok and (second.sock.getsockname()[1] != port) is second.moved


def _relay_to_relay(network, secret) -> bool:
    """Whether two allocations on the relay reach each other (two people both held to it): each asks permission
    for the other's relayed address, and a packet one sends arrives at the other, from the first one's address."""
    with _client(network, secret) as a, _client(network, secret) as b:
        ra, rb = a.allocate(), b.allocate()
        assert ra.ok and rb.ok, (ra, rb)
        if not (a.permit(rb.relayed[0]).ok and b.permit(ra.relayed[0]).ok):
            return False
        payload = secrets.token_bytes(16)
        a.send(rb.relayed[0], rb.relayed[1], payload)
        source, data = b.receive()
        assert data == payload and source[1] == ra.relayed[1]
        a.refresh(0)
        b.refresh(0)
        return True


def test_two_people_both_held_to_the_relay_reach_each_other_only_through_its_own_address(network):
    with relay(network) as (secret, logs):                 # not set: the relay refuses its own address
        assert not _relay_to_relay(network, secret)
    with relay(network, CALL_RELAY_OWN_ADDRESS=network["relay"]) as (secret, logs):
        assert _relay_to_relay(network, secret), logs()[-1500:]
        assert f"relays to this host's own address {network['relay']} over UDP" in logs()
        # That address and nothing more: a public peer still relayed, every private one still refused.
        assert _delivered(network, secret, network["gateway"])
        for peer in IPV4_REFUSED:
            assert _refused(network, secret, peer), peer
        if network["v6"]:
            for peer in (*IPV6_REFUSED, network["relay6"]):
                assert _refused(network, secret, peer, v6=True), peer
    # Behind a 1:1 NAT the relay hands out its public address, and coturn reads a peer there as its own address.
    public = str(network["v4"].network_address + 6)
    with relay(network, CALL_RELAY_OWN_ADDRESS=network["relay"], CALL_RELAY_EXTERNAL_IP=public) as (secret, logs):
        with _client(network, secret) as c:
            assert c.allocate().relayed[0] == public
            c.refresh(0)
        assert _relay_to_relay(network, secret), logs()[-1500:]
    # Anything but the relay's primary address is not used, and says so.
    for wrong in ("10.0.0.9", "127.0.0.1", f"{network['relay']} 10.0.0.4", "10.0.0.0-10.255.255.255", public):
        with relay(network, CALL_RELAY_OWN_ADDRESS=wrong) as (secret, logs):
            assert not _relay_to_relay(network, secret), wrong
            assert _refused(network, secret, "10.0.0.4"), wrong
            assert "CALL_RELAY_OWN_ADDRESS is not this host's primary IPv4 address" in logs(), wrong
    # Nor another address of its own interfaces (a Docker bridge's, a second network's): what listens there stays shut.
    with _second_network() as (other, address):
        with relay(network, attach=(other, address), CALL_RELAY_OWN_ADDRESS=address) as (secret, logs):
            said = logs()
            assert f"CALL_RELAY_OWN_ADDRESS is not this host's primary IPv4 address ({network['relay']})" in said, said
            assert _refused(network, secret, address)
            assert not _relay_to_relay(network, secret)
        # With the primary address allowed, its IPv4 relays are made there only: a browser that reaches the relay at
        # another of its addresses, or over IPv6 asking for an IPv4 relay, still gets one the other side can reach.
        with relay(network, attach=(other, address), CALL_RELAY_OWN_ADDRESS=network["relay"]) as (secret, logs):
            assert {_relayed_at(address, secret) for _ in range(4)} == {network["relay"]}, logs()[-1500:]
            if network["v6"]:
                assert {_relayed_at(network["relay6"], secret) for _ in range(6)} == {network["relay"]}
                assert ipaddress.ip_address(_relayed_at(network["relay"], secret, ipv6=True)) == \
                    ipaddress.ip_address(network["relay6"])        # its IPv6 relays as before
            assert _relay_to_relay(network, secret), logs()[-1500:]


def _relayed_at(server, secret, ipv6=False):
    """The address of a relay made by a browser that reaches the relay at ``server``."""
    name = f"{int(time.time()) + 3600}:{secrets.token_hex(6)}"
    with TurnClient(server, PORT, name, rest_credential(secret, name)) as c:
        allocated = c.allocate(ipv6=ipv6)
        assert allocated.ok, allocated
        c.refresh(0)
        return allocated.relayed[0]


def test_an_external_address_the_relay_cannot_take_does_not_stop_it(network):
    # coturn stopped on each (and Docker restarted it, over and over); the public/private form also made coturn relay
    # to the private address, this host's own.
    public = str(network["v4"].network_address + 6)
    for ext in ("999.1.1.1", f"{public}/{network['relay']}"):
        with relay(network, CALL_RELAY_EXTERNAL_IP=ext) as (secret, logs):
            assert f"CALL_RELAY_EXTERNAL_IP is not one IPv4 address, not used: {ext}" in logs()
            assert _refused(network, secret, network["relay"]), ext
            with _client(network, secret) as c:
                assert c.allocate().relayed[0] == network["relay"], ext
                c.refresh(0)


@contextmanager
def _second_network():
    """A network of the test's own with no route out (Docker's --internal): (its name, an address on it)."""
    name = f"{PREFIX}-{secrets.token_hex(3)}"
    made = False
    try:
        for _try in range(6):
            v4 = ipaddress.ip_network(f"11.{random.randint(1, 254)}.{random.randint(0, 255)}."
                                      f"{8 * random.randint(0, 31)}/29")
            made = run(["docker", "network", "create", "--internal", "--subnet", str(v4), name],
                       timeout=60).returncode == 0
            if made:
                break
        if not made:
            pytest.skip("could not make a second test network")
        yield name, str(v4.network_address + 2)
    finally:
        if made:
            run(["docker", "network", "rm", name], timeout=60)
            assert run(["docker", "network", "inspect", name], timeout=60).returncode != 0, "network left behind"


def _in_use(logs, span) -> int:
    """The relays the relay holds now, counted as `dockvault.py status` counts them, from the relay's /proc/net/udp
    and udp6 (on a host, the host's own: the relay uses the host's network)."""
    texts = [run(["docker", "exec", logs.container, "cat", f"/proc/net/{name}"], timeout=30).stdout
             for name in ("udp", "udp6")]
    return dv.relay_sockets_in_use(span, *texts)


def _until(check, seconds=15.0):
    deadline = time.monotonic() + seconds
    while not check():
        assert time.monotonic() < deadline, "not in time"
        time.sleep(0.5)


def test_a_person_holds_at_most_the_quota_and_the_relay_at_most_its_range_for_two_minutes_each(network):
    span = {"CALL_RELAY_MIN_PORT": "49200", "CALL_RELAY_MAX_PORT": "49209"}
    with relay(network, CALL_RELAY_USER_QUOTA="2", **span) as (secret, logs):
        _until(lambda: _in_use(logs, span) == 0)                    # the start-up check's relay has gone
        person = secrets.token_hex(4)
        with _client(network, secret, person) as a, _client(network, secret, person) as b, \
                _client(network, secret, person) as c:
            first, second = a.allocate(3600), b.allocate()
            assert first.ok and second.ok, (first, second)
            assert (first.lifetime, second.lifetime) == (120, 120)    # never more than 2 minutes, whatever is asked
            assert all(49200 <= answer.relayed[1] <= 49209 for answer in (first, second))
            assert c.allocate().code == 486                          # the person's quota
            _until(lambda: _in_use(logs, span) == 2)
            # Per person: others still get relays, as many as the range has ports (the relay's total quota).
            others = [_client(network, secret) for _ in range(9)]
            try:
                answers = [other.allocate() for other in others]
                assert [answer.ok for answer in answers] == [True] * 8 + [False], answers
                _until(lambda: _in_use(logs, span) == 10)
                for other, answer in zip(others, answers):
                    if answer.ok:
                        other.refresh(0)
            finally:
                for other in others:
                    other.close()
            # A tab that closes the call frees its relays at once.
            a.refresh(0)
            _until(lambda: c.allocate().ok)
        assert "used:" not in logs()


def test_a_crashed_tab_holds_its_relays_two_minutes_at_most(network):
    with relay(network, CALL_RELAY_USER_QUOTA="2") as (secret, logs):
        person = secrets.token_hex(4)
        with _client(network, secret, person) as a, _client(network, secret, person) as b:
            assert a.allocate().ok and b.allocate().ok
            allocated = time.monotonic()
        # Both sockets closed without freeing anything, as a crashed or reloaded tab leaves them.
        with _client(network, secret, person) as c:
            time.sleep(30)
            assert c.allocate().code == 486, "freed before its lifetime ended"
            while not c.allocate().ok:
                assert time.monotonic() - allocated < 135, "held past two minutes"
                time.sleep(3)
        assert time.monotonic() - allocated > 100


def test_in_a_vault_that_keeps_no_addresses_the_log_names_no_peer_and_the_relay_stops_at_once(network):
    """The pinned coturn names a peer it refuses in its log; with KEEP_NO_ADDRESSES the line stays and the address
    goes. coturn is still the container's first process, so a stop reaches it and does not wait to be killed."""
    peer = "198.51.100.77"
    with relay(network) as (secret, logs):
        assert _refused(network, secret, peer)
        _until(lambda: peer in logs())                                 # as shipped, and the control of this test
    with relay(network, KEEP_NO_ADDRESSES="true") as (secret, logs):
        assert _refused(network, secret, peer)
        _until(lambda: "A peer IP - denied" in logs())
        assert _delivered(network, secret, network["gateway"]), logs()[-1500:]
        said = logs()
        assert not re.search(r"[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+", said), said[-1500:]
        refused = [line for line in said.splitlines() if "A peer IP - denied" in line]
        assert all(re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[.]\d+[-+]\d{4} ", line) for line in refused), refused
        first = run(["docker", "exec", logs.container, "cat", "/proc/1/comm"], timeout=60).stdout.strip()
        assert first == "turnserver"
        began = time.monotonic()
        assert run(["docker", "stop", "-t", "30", logs.container], timeout=60).returncode == 0
        assert time.monotonic() - began < 15
        assert run(["docker", "start", logs.container], timeout=60).returncode == 0
        _until(lambda: _udp_ports_bound(logs.container) == {PORT})     # and it starts again
