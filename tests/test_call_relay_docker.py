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
def relay(network, **env):
    """The relay as the compose file starts it, with ``env`` over its defaults; yields (secret, logs())."""
    service = _service()
    secret = secrets.token_hex(32)
    values = dict(_defaults(service), CALL_TURN_SECRET=secret, CALL_RELAY_HOST="relay.test",
                  CALL_RELAY_MIN_PORT="49160", CALL_RELAY_MAX_PORT="49199", **env)
    name = f"{PREFIX}-{secrets.token_hex(3)}"
    args = ["docker", "run", "-d", "--name", name, "--network", network["name"], "--ip", network["relay"],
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

        def logs():
            out = run(["docker", "logs", name], timeout=60)
            return out.stdout + out.stderr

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


IPV4_REFUSED = ("10.0.0.4", "172.16.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.169.254", "0.0.0.1",
                "192.0.2.1", "198.18.0.1", "224.0.0.1")
IPV6_REFUSED = ("::1", "fd00::1", "fe80::1", "2001:db8::1", "64:ff9b::808:808")


def test_the_relay_relays_to_a_public_peer_of_either_family_and_refuses_private_ones(network):
    print("the test network has IPv6:", bool(network["v6"]))
    with relay(network) as (secret, logs):
        assert _delivered(network, secret, network["gateway"]), logs()[-1500:]
        for peer in (*IPV4_REFUSED, network["relay"]):
            assert _refused(network, secret, peer), peer
        if network["v6"]:
            assert _delivered(network, secret, network["gateway6"], v6=True), logs()[-1500:]
            for peer in (*IPV6_REFUSED, network["relay6"]):
                assert _refused(network, secret, peer, v6=True), peer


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
    # Anything but one address of the relay's own interfaces is not used, and says so.
    for wrong in ("10.0.0.9", "127.0.0.1", f"{network['relay']} 10.0.0.4", "10.0.0.0-10.255.255.255", public):
        with relay(network, CALL_RELAY_OWN_ADDRESS=wrong) as (secret, logs):
            assert not _relay_to_relay(network, secret), wrong
            assert _refused(network, secret, "10.0.0.4"), wrong
            assert "CALL_RELAY_OWN_ADDRESS is not an IPv4 address of this host" in logs(), wrong

