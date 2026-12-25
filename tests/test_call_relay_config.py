"""The call relay's configuration as deploy/docker-compose.call-relay.yml writes it, read as the pinned coturn (4.19.2)
reads it.

coturn takes a range's bound at an unspecified address (0.0.0.0 or ::, in any spelling) as open, and then compares
it with addresses of the other family too. Measured against the pinned image, one peer at a time:

  * ``::-::1`` (and ``::-::ffff``, ``::0-::1``, ``0:0:0:0:0:0:0:0-::1``) refused every IPv4 peer;
  * ``::``, ``0.0.0.0`` and ``0.0.0.0-0.0.0.0`` refused every peer, IPv4 and IPv6;
  * ``::1``, ``::1-::2``, ``64:ff9b::-64:ff9b::ffff:ffff``, ``::ffff:0.0.0.0-::ffff:255.255.255.255`` and
    ``10.0.0.0-10.255.255.255`` refused only what they name;
  * coturn refuses 0.0.0.0/8 and :: as peers by itself.

So no range the relay is given, denied or allowed, may have a bound at an unspecified address, nor mix families,
nor run backwards. tests/test_call_relay_docker.py runs the file's own configuration in the pinned image and asks it.
"""
import ipaddress
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
RELAY_FILE = ROOT / "deploy" / "docker-compose.call-relay.yml"


def misread(entry: str):
    """Why coturn 4.19.2 would read ``entry`` (a denied-peer-ip or allowed-peer-ip value) other than as written,
    or None when it reads it as written."""
    bounds = entry.split("-")
    if len(bounds) > 2:
        return "more than two bounds"
    try:
        lo, hi = (ipaddress.ip_address(b) for b in (bounds[0], bounds[-1]))
    except ValueError:
        return "not an address"
    if int(lo) == 0 or int(hi) == 0:          # all zero, as coturn sees it (::ffff:0.0.0.0 is not)
        return "a bound at an unspecified address is read as open, across families"
    if lo.version != hi.version:
        return "the bounds are of two families"
    if lo > hi:
        return "the range runs backwards"
    return None


def _script() -> str:
    import yaml
    service = yaml.safe_load(RELAY_FILE.read_text(encoding="utf-8"))["services"]["call-relay"]
    return service["command"][0].replace("$$", "$")


def _fixed_ranges(script: str) -> list:
    found = re.search(r"for range in (.*?); do", script, re.S)
    assert found, "the relay's list of denied ranges is gone"
    return found.group(1).replace("\\", " ").split()


@pytest.mark.parametrize("entry", ["::-::1", "::-::ffff", "::0-::1", "0:0:0:0:0:0:0:0-::1", "::", "0.0.0.0",
                                   "0.0.0.0-0.0.0.0", "0.0.0.0-0.255.255.255", "::-ffff::", "10.0.0.1-::1",
                                   "10.0.0.9-10.0.0.1", "1-2-3", "nonsense"])
def test_the_forms_coturn_misreads_are_named(entry):
    assert misread(entry)


@pytest.mark.parametrize("entry", ["::1", "::1-::2", "64:ff9b::-64:ff9b::ffff:ffff", "10.0.0.0-10.255.255.255",
                                   "::ffff:0.0.0.0-::ffff:255.255.255.255", "0.0.0.1-0.255.255.255", "8.8.8.8"])
def test_the_forms_coturn_reads_as_written_pass(entry):
    assert misread(entry) is None


def test_every_range_the_relay_refuses_is_read_as_written():
    script = _script()
    ranges = _fixed_ranges(script)
    assert len(ranges) >= 25
    wrong = {r: misread(r) for r in ranges if misread(r)}
    assert not wrong, wrong
    # And each still refuses what it is there for: the IPv6 loopback, the private and reserved IPv4 ranges.
    covered = [ipaddress.ip_address(a) for a in ("::1", "0.0.0.1", "10.1.2.3", "127.0.0.1", "169.254.169.254",
                                                 "172.16.0.1", "192.168.1.1", "100.64.0.1", "fd00::1", "fe80::1",
                                                 "2001:db8::1", "64:ff9b::808:808")]
    for address in covered:
        assert any(ipaddress.ip_address(r.split("-")[0]) <= address <= ipaddress.ip_address(r.split("-")[-1])
                   for r in ranges if ipaddress.ip_address(r.split("-")[0]).version == address.version), address
    # Nothing outside them: a public address of either family is in no range.
    for public in ("8.8.8.8", "2001:4860:4860::8888"):
        address = ipaddress.ip_address(public)
        assert not any(ipaddress.ip_address(r.split("-")[0]) <= address <= ipaddress.ip_address(r.split("-")[-1])
                       for r in ranges if ipaddress.ip_address(r.split("-")[0]).version == address.version), public
    # Every other range the script writes is made from an address it read, or from the operator's list below.
    literal = re.findall(r'echo "(?:denied|allowed)-peer-ip=([^"$]+)"', script)
    assert literal == [], literal


def _allowed_ranges(allowed, hosts):
    """Run the relay's own awk program (from the compose file) over ``allowed`` with the host addresses ``hosts``:
    (the allowed-peer-ip lines, the warnings)."""
    text = RELAY_FILE.read_text(encoding="utf-8")
    start = text.index('awk -v hosts="$$hosts" \'') + len('awk -v hosts="$$hosts" \'')
    end = text.index("            }'", start) + len("            }")
    program = text[start:end].replace("$$", "$")
    out = subprocess.run([shutil.which("awk"), "-v", f"hosts={hosts}", program], input="\n".join(allowed) + "\n",
                         capture_output=True, text=True, timeout=20)
    return out.stdout.split(), out.stderr


@pytest.mark.skipif(shutil.which("awk") is None, reason="needs awk")
def test_a_range_the_operator_opens_never_has_a_bound_coturn_reads_as_open():
    lines, warned = _allowed_ranges(["0.0.0.0-10.0.0.5", "0.0.0.0", "0.0.0.0-0.0.0.0", "10.0.0.0-10.0.0.2"],
                                    "10.0.0.4")
    assert lines == ["allowed-peer-ip=0.0.0.1-10.0.0.3", "allowed-peer-ip=10.0.0.5-10.0.0.5",
                     "allowed-peer-ip=10.0.0.0-10.0.0.2"]
    assert warned.count("not used: 0.0.0.0") == 2
    assert all(misread(line.split("=", 1)[1]) is None for line in lines)


# --------------------------------------------------------------------------- the relay's own address

import argparse  # noqa: E402
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("dockvault_relay_config_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

# /proc/net/udp and /proc/net/udp6 of a host whose relay works on 10.0.0.5 (little-endian words, as amd64 has).
UDP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
  1: 0500000A:0D96 00000000:0000 07 00000000:00000000 00:00000000 00000000 65534 0 1 2 0000000000000000 0
  2: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0 0 2 2 0000000000000000 0
  3: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101 0 3 2 0000000000000000 0
  4: 0500000A:C008 00000000:0000 07 00000000:00000000 00:00000000 00000000 65534 0 4 2 0000000000000000 0
  5: 0500000A:C009 00000000:0000 07 00000000:00000000 00:00000000 00000000 65534 0 5 2 0000000000000000 0
  6: 0500000A:A1B2 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000 0 6 2 0000000000000000 0
  7: 0600000A:0202 00000000:0000 07 00000000:00000000 00:00000000 00000000     0 0 7 2 0000000000000000 0
"""


def _udp6(*rows):
    """/proc/net/udp6 with a line for each (local address and port, uid)."""
    tail = " 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 %5s 0 %d 2 0 0"
    return "  sl  local_address remote_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n" + "".join(
        "  %d: %s%s\n" % (i, local, tail % (uid, i)) for i, (local, uid) in enumerate(rows, 1))


UDP6 = _udp6(("00000000000000000000000000000000:14E9", 0), ("0000000000000000FFFF00000500000A:007B", 0),
             ("00000000000000000000000001000000:0035", 101))
RELAY_ON = {"CALL_RELAY": "on", "CALL_RELAY_HOST": "vault.example.com"}


@pytest.fixture(autouse=True)
def _no_containers(monkeypatch):
    """Docker is not asked: no running container publishes anything, unless a test says otherwise."""
    monkeypatch.setattr(dv, "docker_ports_text", lambda *a, **k: "")
# /proc/net/fib_trie of that host: its own addresses 10.0.0.5 (primary), 127.0.0.1 and a Docker bridge's 172.17.0.1.
FIB = """Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.0.0.0/24 2 0 2
        +-- 10.0.0.0/29 2 0 2
           |-- 10.0.0.0
              /24 link UNICAST
           |-- 10.0.0.5
              /32 host LOCAL
        |-- 10.0.0.255
           /32 link BROADCAST
     +-- 127.0.0.0/8 2 0 2
        |-- 127.0.0.1
           /32 host LOCAL
     |-- 172.17.0.1
        /32 host LOCAL
Local:
  +-- 0.0.0.0/0 3 0 5
     |-- 10.0.0.5
        /32 host LOCAL
"""


def test_the_listeners_on_the_relays_own_address_are_read_from_proc():
    # Bound to it, to every IPv4 address, to every address of an IPv6 socket, or to it as an IPv4-mapped address; not
    # a loopback socket, another address, the IPv6 loopback, or a socket connected to one peer.
    assert dv.udp_ports_listening_on("10.0.0.5", UDP, UDP6) == [68, 123, 3478, 5353, 49160, 49161]
    assert dv.udp_ports_listening_on("10.0.0.6", UDP, "") == [68, 514]
    assert dv.udp_sockets_listening_on("10.0.0.5", UDP, "") == [(68, "0"), (3478, "65534"), (49160, "65534"),
                                                                (49161, "65534")]
    assert dv.describe_udp_ports({3478, 49160, 49161}, {68}, {}) == (
        "3478 (the relay), 2 in the relay's range 49160-49359 (its connections), 68")
    assert dv.describe_udp_ports(set(), set(), {}) == "nothing"


# Another program's socket at a port of the relay's range (an outgoing resolver socket, a game server: the default
# range sits inside Linux's range of ports handed out to any program), on every IPv4 address, uid 1000.
OTHER_IN_RANGE = "\n  8: 00000000:C030 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000 0 8 2 0 0\n"


def test_a_port_in_the_relays_range_is_the_relays_only_when_the_relay_holds_it():
    only_relay = "\n".join(UDP.splitlines()[:2] + UDP.splitlines()[4:6])
    lines, unsafe = dv.own_address_listener_lines("10.0.0.5", (49160, 49359), only_relay + OTHER_IN_RANGE, "", "")
    assert unsafe and lines[0][1] == "yellow", lines
    assert ("3478 (the relay), 2 in the relay's range 49160-49359 (its connections), 49200 (a port of the relay's, "
            "held by something else)") in lines[0][0]
    # A container publishing a port of that range is not the relay either (the relay publishes nothing).
    lines, unsafe = dv.own_address_listener_lines("10.0.0.5", (49160, 49359), only_relay, "",
                                                  "0.0.0.0:49300->53/udp")
    assert unsafe and lines[0][1] == "yellow" and "49300 (a container publishes it)" in lines[0][0], lines
    # Nor the relay's own port held by another user.
    lines, unsafe = dv.own_address_listener_lines("10.0.0.5", (49160, 49359), UDP.replace(" 65534 0 1 ", "  1000 0 1 "),
                                                  "", "")
    assert unsafe and "3478 (a port of the relay's, held by something else)" in lines[0][0], lines
    # Status says so the same way.
    on = dict(RELAY_ON, CALL_RELAY_OWN_ADDRESS="10.0.0.5")
    text, colour = dv.call_relay_status_lines(on, only_relay + OTHER_IN_RANGE, "", FIB, lambda: "10.0.0.5",
                                              lambda: "")[-1]
    assert colour == "yellow" and "49200 (a port of the relay's, held by something else)" in text, text


def test_status_says_whether_the_relay_reaches_its_own_address_and_what_listens_there():
    assert dv.call_relay_status_lines({}, UDP, UDP6) == []                          # no relay, nothing said
    (_used, off) = dv.call_relay_status_lines(RELAY_ON, UDP, UDP6)                # the ports in use, then this
    assert "cannot reach each other" in off[0] and "CALL_RELAY_OWN_ADDRESS is not set" in off[0]
    on = dict(RELAY_ON, CALL_RELAY_OWN_ADDRESS="10.0.0.5")
    _used, own, listening = dv.call_relay_status_lines(on, UDP, UDP6, FIB, lambda: "10.0.0.5", lambda: "")
    assert "relays to this host's own address 10.0.0.5 over UDP" in own[0]
    assert listening == ("UDP listening on 10.0.0.5 now (reachable through the relay): 3478 (the relay), 2 in the "
                         "relay's range 49160-49359 (its connections), 68, 123, 5353 (host sockets and the ports "
                         "containers publish; a port another firewall rule forwards is not listed).", "yellow")
    only_relay = UDP.splitlines()[:2] + UDP.splitlines()[4:6]

    def primary():
        return "10.0.0.5"
    assert dv.call_relay_status_lines(on, "\n".join(only_relay), "", FIB, primary, lambda: "")[2][1] == "grey"
    # Where /proc/net/udp cannot be read, the ports in use go unsaid, but what listens on the address is never
    # passed over in silence: the operator is told it could not be read.
    unread = dv.call_relay_status_lines(on, None, None, FIB, lambda: "10.0.0.5")
    assert unread[1:] == [("What listens for UDP on 10.0.0.5 (reachable through the relay) could not be read here "
                           "(/proc/net/udp).", "yellow")] and len(unread) == 2
    (_used, bad) = dv.call_relay_status_lines(dict(RELAY_ON, CALL_RELAY_OWN_ADDRESS="127.0.0.1"), UDP, UDP6)
    assert bad[1] == "red" and "not used" in bad[0]


def test_status_claims_no_relaying_to_an_address_the_relay_does_not_take():
    assert dv.host_ipv4_addresses(FIB) == {"10.0.0.5", "127.0.0.1", "172.17.0.1"}
    assert dv.host_ipv4_addresses(None) is None
    for own, primary, why in (("10.0.0.9", "10.0.0.5", "10.0.0.9 is not an address of this host"),
                              ("172.17.0.1", "10.0.0.5", "is not this host's primary IPv4 address (10.0.0.5)"),
                              ("10.0.0.5", None, "is not this host's primary IPv4 address (none found)")):
        lines = dv.call_relay_status_lines(dict(RELAY_ON, CALL_RELAY_OWN_ADDRESS=own), UDP, UDP6, FIB,
                                           lambda primary=primary: primary)
        assert not [text for text, _colour in lines if "relays to this host's own address" in text], (own, lines)
        assert lines[-1][1] == "red" and why in lines[-1][0] and "does not use it" in lines[-1][0], lines[-1]
    # Where this host's addresses cannot be read (not Linux), nothing is claimed either way.
    unread = dv.call_relay_status_lines(dict(RELAY_ON, CALL_RELAY_OWN_ADDRESS="10.0.0.5"), UDP, UDP6, None,
                                        lambda: "10.0.0.5")
    assert not [text for text, _colour in unread if "relays to this host's own address" in text]
    assert unread[-1][1] == "yellow" and "could not be checked" in unread[-1][0]


def test_status_asks_the_network_and_docker_nothing_for_a_relay_without_an_own_address():
    def asked(*_a):
        raise AssertionError("asked")
    for env in ({}, RELAY_ON, dict(RELAY_ON, CALL_RELAY_OWN_ADDRESS="127.0.0.1")):
        dv.call_relay_status_lines(env, UDP, UDP6, FIB, asked, asked)
    # Nor for an address that is none of this host's: it is refused before the primary address is asked.
    dv.call_relay_status_lines(dict(RELAY_ON, CALL_RELAY_OWN_ADDRESS="10.0.0.9"), UDP, UDP6, FIB, asked, asked)


# /proc/net/route of that host: its default route through 10.0.0.1 on eth0, the subnet 10.0.0.0/24 and a host route to
# the gateway there, and a Docker bridge (each address in the kernel's own byte order, as on x86 and ARM).
ROUTE = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
eth0\t0100000A\t00000000\t0005\t0\t0\t100\tFFFFFFFF\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
"""


def test_the_primary_address_is_read_from_the_routing_table_as_the_relay_finds_it():
    primary = dv.host_primary_ipv4_from_proc
    assert primary(ROUTE, FIB) == "10.0.0.5"
    default = "eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    assert primary(ROUTE.replace(default, ""), FIB) is None                       # no route out: none
    # The lowest metric wins, and a more specific route over the default (as for `ip route get 192.0.2.1`).
    bridge = "docker0\t00000000\t020011AC\t0003\t0\t0\t50\t00000000\t0\t0\t0\n"
    assert primary(ROUTE + bridge, FIB) == "172.17.0.1"
    assert primary(ROUTE + bridge.replace("\t50\t", "\t200\t"), FIB) == "10.0.0.5"
    specific = "docker0\t000200C0\t020011AC\t0003\t0\t0\t500\t00FFFFFF\t0\t0\t0\n"
    assert primary(ROUTE + specific, FIB) == "172.17.0.1"
    assert primary(ROUTE + specific.replace("0003", "0203"), FIB) is None      # unreachable
    # What /proc does not tell is not guessed: two routes alike, two addresses on the subnet, a text missing.
    assert primary(ROUTE + bridge.replace("\t50\t", "\t100\t"), FIB) == dv.PRIMARY_UNKNOWN
    assert primary(ROUTE, FIB + "     |-- 10.0.0.6\n        /32 host LOCAL\n") == dv.PRIMARY_UNKNOWN
    assert primary(ROUTE, FIB.replace("10.0.0.5", "10.0.1.5")) == dv.PRIMARY_UNKNOWN
    assert primary(None, FIB) == primary(ROUTE, None) == primary("header\neth0 garbled", FIB) == dv.PRIMARY_UNKNOWN


def test_status_makes_no_claim_where_the_routing_table_does_not_tell():
    on = dict(RELAY_ON, CALL_RELAY_OWN_ADDRESS="10.0.0.5")
    lines = dv.call_relay_status_lines(on, UDP, UDP6, FIB, lambda: dv.PRIMARY_UNKNOWN)
    said = [line for line in lines if "10.0.0.5" in line[0]]
    assert said[0] == ("CALL_RELAY_OWN_ADDRESS 10.0.0.5 is an address of this host: whether it is the primary one, "
                       "which the relay relays to, could not be told here (from /proc/net/route); the relay's log "
                       "says.", "yellow")
    assert said[1][0].startswith("UDP listening on 10.0.0.5 now") and "red" not in [c for _t, c in lines]


def test_status_reads_the_primary_address_from_proc_and_connects_to_nothing(tmp_path, monkeypatch, capsys):
    import socket

    app = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=combined\n", encoding="utf-8")
    env = dict(RELAY_ON, COMPOSE_PROFILES="combined", CALL_RELAY_OWN_ADDRESS="10.0.0.5")
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    monkeypatch.setattr(app, "_load_env", lambda: dict(env))
    monkeypatch.setattr(app, "_passkey_addresses", lambda: None)
    monkeypatch.setattr(app, "_run_dc", lambda *a, **k: subprocess.CompletedProcess(a, 0, "", ""))
    monkeypatch.setattr(dv, "container_running", lambda name, run=None: False)
    monkeypatch.setattr(dv, "container_exists", lambda name: False)
    texts = {"/proc/net/udp": UDP, "/proc/net/udp6": UDP6, "/proc/net/fib_trie": FIB, "/proc/net/route": ROUTE}
    monkeypatch.setattr(dv, "read_proc_text", texts.get)

    def no_connection(*_a, **_k):
        raise AssertionError("status connected")
    monkeypatch.setattr(socket, "create_connection", no_connection)
    monkeypatch.setattr(socket.socket, "connect", no_connection)
    app.status()
    out = capsys.readouterr().out
    assert "Call relay: relays to this host's own address 10.0.0.5 over UDP" in out, out


# `docker ps --format {{.Ports}}`: a container publishing UDP 5353 on every address (both families), one TCP and UDP
# ports on 10.0.0.5, one on another address and one on the loopback.
PORTS = """0.0.0.0:5353->53/udp, [::]:5353->53/udp, 0.0.0.0:8443->443/tcp
10.0.0.5:6000-6002->6000-6002/udp, 10.0.0.6:7000->7000/udp, 127.0.0.1:8125->8125/udp

:::161->161/udp
"""


def test_the_udp_ports_containers_publish_on_the_relays_own_address_are_listed():
    assert dv.published_udp_ports(PORTS, "10.0.0.5") == [161, 5353, 6000, 6001, 6002]
    assert dv.published_udp_ports(PORTS, "10.0.0.6") == [161, 5353, 7000]
    assert dv.published_udp_ports("0.0.0.0:8443->443/tcp", "10.0.0.5") == []
    # Status: no host socket but the relay's own there, yet a container's port is reachable (Docker forwards a packet
    # the host sends to its own address): listed, and yellow.
    on = dict(RELAY_ON, CALL_RELAY_OWN_ADDRESS="10.0.0.5")
    only_relay = "\n".join(UDP.splitlines()[:2] + UDP.splitlines()[4:6])
    text, colour = dv.call_relay_status_lines(on, only_relay, "", FIB, lambda: "10.0.0.5", lambda: PORTS)[-1]
    assert colour == "yellow" and "161 (a container publishes it), 5353 (a container publishes it), 6000" in text
    # Docker not asked: said plainly, and yellow, since the list may be short.
    text, colour = dv.call_relay_status_lines(on, only_relay, "", FIB, lambda: "10.0.0.5", lambda: None)[-1]
    assert colour == "yellow" and "host sockets only: the ports containers publish could not be listed" in text


@pytest.mark.parametrize("ports, default", [("", True), (PORTS, False), (None, False)])
def test_setup_counts_what_containers_publish_before_it_offers_the_own_address(tmp_path, monkeypatch, capsys, ports,
                                                                               default):
    asked = []

    def fake_confirm(prompt, pal, default=True):
        if prompt.startswith("Let two people who both hide"):
            asked.append(default)
            return default
        return prompt.startswith("Run a call relay")

    monkeypatch.setattr(dv, "ask", lambda prompt, pal, default=None:
                        "vault.example.com" if prompt.startswith("Public DNS name") else default or "")
    monkeypatch.setattr(dv, "ask_secret", lambda *a, **k: "Strong-Pass-1234")
    monkeypatch.setattr(dv, "confirm", fake_confirm)
    monkeypatch.setattr(dv, "host_primary_ipv4", lambda: "10.0.0.5")
    monkeypatch.setattr(dv, "relay_address_guess", lambda host: None)
    only_relay = "\n".join(UDP.splitlines()[:2] + UDP.splitlines()[4:6])
    monkeypatch.setattr(dv, "read_proc_text", lambda path: only_relay if path.endswith("udp") else "")
    monkeypatch.setattr(dv, "docker_ports_text", lambda *a, **k: ports)
    dv.DockVault(dv.Palette(False), root=str(tmp_path))._collect_setup_config(argparse.Namespace())
    assert asked == [default]
    out = capsys.readouterr().out
    if ports:
        assert "5353 (a container publishes it)" in out
    if ports is None:
        assert "could not be listed" in out


@pytest.mark.parametrize("address, ok", [("10.0.0.5", True), ("192.168.1.20", True), ("8.8.4.4", True),
                                         ("127.0.0.1", False), ("169.254.1.1", False), ("0.0.0.0", False),
                                         ("224.0.0.1", False), ("240.0.0.1", False), ("10.0.0.0/8", False),
                                         ("10.0.0.5 10.0.0.6", False), ("::1", False), ("", False), (None, False)])
def test_the_relays_own_address_is_one_usable_ipv4_address(address, ok):
    assert dv.relay_own_address_ok(address) is ok


def _setup(tmp_path, *flags):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = dv.build_parser().parse_args(["setup", "--non-interactive", "--server-name", "vault.example.com",
                                         "--admin-password", "Strong-Pass-1234", "--call-relay", *flags])
    return tool._collect_setup_config(args)


@pytest.mark.parametrize("own", ["auto", "10.0.0.9"])
def test_an_unattended_setup_without_the_relay_ignores_its_own_address(tmp_path, monkeypatch, own):
    def no_lookup():
        raise AssertionError("looked up the primary address for a relay that is not run")

    monkeypatch.setattr(dv, "host_primary_ipv4", no_lookup)
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = dv.build_parser().parse_args(["setup", "--non-interactive", "--server-name", "vault.example.com",
                                         "--admin-password", "Strong-Pass-1234", "--call-relay-own-address", own])
    cfg = tool._collect_setup_config(args)
    assert not cfg.get("call_relay") and cfg["call_relay_own_address"] is None


def test_an_unattended_setup_allows_the_relays_own_address_only_when_named(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(dv, "host_primary_ipv4", lambda: "10.0.0.5")
    monkeypatch.setattr(dv, "read_proc_text", lambda path: UDP6 if path.endswith("6") else UDP)
    assert _setup(tmp_path)["call_relay_own_address"] is None
    assert "--call-relay-own-address auto" in capsys.readouterr().out
    cfg = _setup(tmp_path, "--call-relay-own-address", "10.0.0.5")
    assert cfg["call_relay_own_address"] == "10.0.0.5"
    assert "UDP listening on 10.0.0.5 now: 3478 (the relay)" in capsys.readouterr().out    # shown all the same
    assert "CALL_RELAY_OWN_ADDRESS=10.0.0.5" in "\n".join(dv.build_env_lines(cfg))
    assert _setup(tmp_path, "--call-relay-own-address", "auto")["call_relay_own_address"] == "10.0.0.5"
    # Only the primary address: another of the host's (a Docker bridge's, a second network's) the relay refuses.
    for wrong in ("172.17.0.1", "10.0.0.6", "127.0.0.1", "10.0.0.0-10.0.0.9", "vault.example.com"):
        with pytest.raises(SystemExit):
            _setup(tmp_path, "--call-relay-own-address", wrong)
    monkeypatch.setattr(dv, "host_primary_ipv4", lambda: None)
    for given in ("auto", "10.0.0.5"):
        with pytest.raises(SystemExit):
            _setup(tmp_path, "--call-relay-own-address", given)


@pytest.mark.parametrize("yes", [True, False])
def test_an_interactive_setup_shows_what_listens_and_offers_the_primary_address(tmp_path, monkeypatch, capsys, yes):
    asked = []

    def fake_ask(prompt, pal, default=None):
        if prompt.startswith("Public DNS name"):
            return "vault.example.com"
        assert not prompt.startswith("This host's address"), "only the primary address is taken: none is asked"
        return default or ""

    def fake_confirm(prompt, pal, default=True):
        if prompt.startswith("Run a call relay"):
            return True
        if prompt.startswith("Let two people who both hide"):
            assert "this host's primary address 10.0.0.5" in prompt
            # A firewall that blocks the service from outside does not protect it from the relay: said where asked.
            assert "host firewall usually does not stop that (the packets arrive on the loopback interface" in prompt
            asked.append(default)
            return yes
        return default

    monkeypatch.setattr(dv, "ask", fake_ask)
    monkeypatch.setattr(dv, "ask_secret", lambda *a, **k: "Strong-Pass-1234")
    monkeypatch.setattr(dv, "confirm", fake_confirm)
    monkeypatch.setattr(dv, "host_primary_ipv4", lambda: "10.0.0.5")
    monkeypatch.setattr(dv, "relay_address_guess", lambda host: None)
    monkeypatch.setattr(dv, "read_proc_text", lambda path: UDP6 if path.endswith("6") else UDP)
    cfg = dv.DockVault(dv.Palette(False), root=str(tmp_path))._collect_setup_config(argparse.Namespace())
    assert asked == [False]                    # no by default: something other than the relay takes UDP there
    assert cfg["call_relay_own_address"] == ("10.0.0.5" if yes else None)
    out = capsys.readouterr().out
    assert ("UDP listening on 10.0.0.5 now: 3478 (the relay), 2 in the relay's range 49160-49359 (its connections), "
            "68, 123, 5353 (host sockets and the ports containers publish") in out
    assert "the answer below is no unless you say yes" in out


ONLY_THE_RELAY = "\n".join(UDP.splitlines()[:2] + UDP.splitlines()[4:6])     # its port and two of its relays


@pytest.mark.parametrize("udp, default", [(ONLY_THE_RELAY, True), (None, False)])
def test_the_own_address_is_offered_by_default_only_when_nothing_but_the_relay_takes_udp_there(
        tmp_path, monkeypatch, capsys, udp, default):
    asked = []

    def fake_confirm(prompt, pal, default=True):
        if prompt.startswith("Let two people who both hide"):
            asked.append(default)
            return default
        return prompt.startswith("Run a call relay")

    monkeypatch.setattr(dv, "ask", lambda prompt, pal, default=None:
                        "vault.example.com" if prompt.startswith("Public DNS name") else default or "")
    monkeypatch.setattr(dv, "ask_secret", lambda *a, **k: "Strong-Pass-1234")
    monkeypatch.setattr(dv, "confirm", fake_confirm)
    monkeypatch.setattr(dv, "host_primary_ipv4", lambda: "10.0.0.5")
    monkeypatch.setattr(dv, "relay_address_guess", lambda host: None)
    monkeypatch.setattr(dv, "read_proc_text", lambda path: None if udp is None else udp if path.endswith("udp") else "")
    cfg = dv.DockVault(dv.Palette(False), root=str(tmp_path))._collect_setup_config(argparse.Namespace())
    assert asked == [default]
    assert cfg["call_relay_own_address"] == ("10.0.0.5" if default else None)
    out = capsys.readouterr().out
    if udp is None:
        assert "What listens for UDP on 10.0.0.5 could not be read" in out
    else:
        assert "UDP listening on 10.0.0.5 now: 3478 (the relay), 2 in the relay's range" in out
        assert "no unless you say yes" not in out


def test_an_interactive_setup_without_a_primary_address_does_not_offer_it(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(dv, "ask", lambda prompt, pal, default=None:
                        "vault.example.com" if prompt.startswith("Public DNS name") else default or "")
    monkeypatch.setattr(dv, "ask_secret", lambda *a, **k: "Strong-Pass-1234")
    asked = []
    monkeypatch.setattr(dv, "confirm", lambda prompt, pal, default=True:
                        asked.append(prompt) or prompt.startswith("Run a call relay"))
    monkeypatch.setattr(dv, "host_primary_ipv4", lambda: None)
    monkeypatch.setattr(dv, "relay_address_guess", lambda host: None)
    cfg = dv.DockVault(dv.Palette(False), root=str(tmp_path))._collect_setup_config(argparse.Namespace())
    assert cfg["call_relay_own_address"] is None
    assert not [prompt for prompt in asked if prompt.startswith("Let two people who both hide")]
    assert "primary IPv4 address could not be found" in capsys.readouterr().out


# --------------------------------------------------------------------------- quota, ports and lifetime

import os  # noqa: E402


def _relay_conf(tmp_path, **env):
    """Run the relay's own start-up script (from the compose file, as compose hands it to the container) with the
    compose file's defaults and ``env`` over them, turnserver replaced by a stand-in that prints the file it is
    given: (the configuration's lines, the warnings). The secret line is dropped."""
    text = RELAY_FILE.read_text(encoding="utf-8")
    block = text[text.index("    environment:\n"):text.index("    # The settings are written")]
    values = {name: default for name, default in re.findall(r"(\w+): \$\{\w+:-([^}]*)\}", block)}
    values.update(CALL_TURN_SECRET="ab" * 16, CALL_RELAY_HOST="relay.test", **env)
    script = text[text.index("      - |\n") + len("      - |\n"):]
    script = "\n".join(line[8:] for line in script.splitlines()).replace("$$", "$")
    conf = tmp_path / "turnserver.conf"
    script = script.replace("conf=/tmp/turnserver.conf", f"conf={conf}")
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    stand_in = bindir / "turnserver"
    stand_in.write_text('#!/bin/sh\ncat "$2"\n', encoding="utf-8")
    stand_in.chmod(0o755)
    run_env = {"PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}", **values}
    out = subprocess.run(["sh", "-c", script], env=run_env, capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr[-800:]
    return [line for line in out.stdout.splitlines() if not line.startswith("static-auth-secret=")], out.stderr


needs_sh = pytest.mark.skipif(os.name != "posix" or shutil.which("sh") is None, reason="runs the relay's sh script")


@needs_sh
def test_the_relay_takes_no_tls_or_dtls_and_opens_no_console(tmp_path):
    lines, _ = _relay_conf(tmp_path)
    for line in ("no-tls", "no-cli"):
        assert lines.count(line) == 1, (line, lines)
    # DTLS is off unless a line turns it on: "no-dtls" is no option of this coturn, which warns of it at each start.
    assert not [line for line in lines if "dtls" in line], lines
    assert not [line for line in lines if line.startswith(("cli-", "cert=", "pkey=", "cipher-list="))], lines


@needs_sh
def test_the_relay_grants_two_minutes_and_takes_its_quota_and_range_from_the_settings(tmp_path):
    lines, warned = _relay_conf(tmp_path)
    assert {"min-port=49160", "max-port=49359", "user-quota=30", "total-quota=200",
            "max-allocate-lifetime=120", "no-tcp-relay"} <= set(lines), lines
    assert not warned.count("not used") and "used:" not in warned
    lines, _ = _relay_conf(tmp_path, CALL_RELAY_USER_QUOTA="45", CALL_RELAY_MIN_PORT="50000",
                           CALL_RELAY_MAX_PORT="50499")
    assert {"min-port=50000", "max-port=50499", "user-quota=45", "total-quota=500"} <= set(lines), lines
    # Exactly one of each: a later line would win in coturn.
    for key in ("user-quota", "total-quota", "max-allocate-lifetime", "min-port", "max-port"):
        assert sum(line.startswith(key + "=") for line in lines) == 1, key


@needs_sh
@pytest.mark.parametrize("env, said", [
    ({"CALL_RELAY_USER_QUOTA": "lots"}, "CALL_RELAY_USER_QUOTA is not a whole number from 1 to 65535, 30 used: lots"),
    ({"CALL_RELAY_USER_QUOTA": "0"}, "30 used: 0"),
    ({"CALL_RELAY_USER_QUOTA": "-5"}, "30 used: -5"),
    ({"CALL_RELAY_USER_QUOTA": ""}, "30 used: "),
    ({"CALL_RELAY_USER_QUOTA": "030"}, "30 used: 030"),
    ({"CALL_RELAY_USER_QUOTA": "70000"}, "30 used: 70000"),
    ({"CALL_RELAY_USER_QUOTA": "9" * 22}, "30 used: " + "9" * 22),
    # A leading zero (sh reads the number as octal, and 049160 is none: the script stopped) or more than five digits
    # (each comparison failed, and the value was written as it was).
    ({"CALL_RELAY_MIN_PORT": "049160"}, "49160-49359 used: 049160-49359"),
    ({"CALL_RELAY_MAX_PORT": "049359"}, "49160-49359 used: 49160-049359"),
    ({"CALL_RELAY_MAX_PORT": "4" * 22}, "49160-49359 used: 49160-" + "4" * 22),
    ({"CALL_RELAY_MIN_PORT": "1" * 22, "CALL_RELAY_MAX_PORT": "2" * 22}, "49160-49359 used: " + "1" * 22),
    ({"CALL_RELAY_MIN_PORT": "49400", "CALL_RELAY_MAX_PORT": "49300"}, "49160-49359 used: 49400-49300"),
    ({"CALL_RELAY_MIN_PORT": "80", "CALL_RELAY_MAX_PORT": "90"}, "49160-49359 used: 80-90"),
    ({"CALL_RELAY_MAX_PORT": "70000"}, "49160-49359 used: 49160-70000"),
    ({"CALL_RELAY_MIN_PORT": "4916O"}, "49160-49359 used: 4916O-49359"),
    ({"CALL_RELAY_MAX_PORT": ""}, "49160-49359 used: 49160-"),
])
def test_a_quota_or_range_the_relay_cannot_take_is_logged_and_the_default_used(tmp_path, env, said):
    lines, warned = _relay_conf(tmp_path, **env)
    assert said in warned, warned
    if "CALL_RELAY_USER_QUOTA" in env:
        assert "user-quota=30" in lines
    else:
        assert {"min-port=49160", "max-port=49359", "total-quota=200"} <= set(lines)


@pytest.mark.parametrize("quota", ["lots", "0", "-5", "030", "70000", "9" * 22, " 4 5"])
def test_status_repeats_a_quota_the_relay_does_not_take(quota):
    on = {**RELAY_ON, "CALL_RELAY_USER_QUOTA": quota}
    said = [line for line in dv.call_relay_status_lines(on, None, None) if "CALL_RELAY_USER_QUOTA" in line[0]]
    assert said == [("CALL_RELAY_USER_QUOTA is not a whole number from 1 to 65535 (%s): the relay lets one person "
                     "hold 30 relays at once." % quota.strip(), "yellow")]


@pytest.mark.parametrize("quota", [None, "", "1", "45", "65535"])
def test_status_says_nothing_of_a_quota_the_relay_takes(quota):
    on = {**RELAY_ON, **({} if quota is None else {"CALL_RELAY_USER_QUOTA": quota})}
    assert not [line for line in dv.call_relay_status_lines(on, None, None) if "QUOTA" in line[0]]


# coturn stops on each of these (measured on the pinned image): the address it is given to hand out is also written as
# a refused peer, and coturn reads that line strictly. Docker would restart it, over and over. coturn's own
# public/private form is refused too: coturn then relays to the private address, this host's own.
BAD_EXTERNAL = ["garbage", "999.1.1.1", "203.0.113.7/10.0.0.5", "203.0.113.7/", "203.0.113.7 198.51.100.7",
                "relay.example.com", "203.0.113.07", "203.0.113", "0.0.0.0", "2001:db8::7"]


@needs_sh
@pytest.mark.parametrize("ext", BAD_EXTERNAL)
def test_an_external_address_the_relay_cannot_take_is_logged_and_not_used(tmp_path, ext):
    lines, warned = _relay_conf(tmp_path, CALL_RELAY_EXTERNAL_IP=ext)
    assert "CALL_RELAY_EXTERNAL_IP is not one IPv4 address, not used: " + ext in warned, warned
    assert not [line for line in lines if line.startswith("external-ip=")
                or line in ["denied-peer-ip=" + word for word in ext.split()]], lines
    lines, warned = _relay_conf(tmp_path, CALL_RELAY_EXTERNAL_IP="203.0.113.7")
    assert {"external-ip=203.0.113.7", "denied-peer-ip=203.0.113.7"} <= set(lines) and "EXTERNAL" not in warned


@pytest.mark.parametrize("ext", BAD_EXTERNAL)
def test_status_repeats_an_external_address_the_relay_does_not_take(ext):
    said = [line for line in dv.call_relay_status_lines(dict(RELAY_ON, CALL_RELAY_EXTERNAL_IP=ext), None, None)
            if "EXTERNAL" in line[0]]
    assert said == [("CALL_RELAY_EXTERNAL_IP is not one IPv4 address (%s): the relay does not use it, and hands "
                     "browsers this host's own address." % ext, "yellow")]
    for good in ("", "203.0.113.7", "10.0.0.1"):
        assert not [line for line in dv.call_relay_status_lines(dict(RELAY_ON, CALL_RELAY_EXTERNAL_IP=good), None,
                                                                None) if "EXTERNAL" in line[0]]


def test_setup_writes_the_relays_range_and_quota_only_as_given(tmp_path):
    cfg = _setup(tmp_path)
    env = dv.parse_env("\n".join(dv.build_env_lines(cfg)))
    assert "CALL_RELAY_MIN_PORT" not in env and "CALL_RELAY_USER_QUOTA" not in env
    cfg = _setup(tmp_path, "--call-relay-ports", "50000-50499", "--call-relay-user-quota", "45")
    env = dv.parse_env("\n".join(dv.build_env_lines(cfg)))
    assert (env["CALL_RELAY_MIN_PORT"], env["CALL_RELAY_MAX_PORT"], env["CALL_RELAY_USER_QUOTA"]) == (
        "50000", "50499", "45")
    assert dv.relay_ports(env) == (3478, 50000, 50499)
    for flags in (("--call-relay-ports", "50000"), ("--call-relay-ports", "50499-50000"),
                  ("--call-relay-ports", "80-90"), ("--call-relay-ports", "3000-4000"),
                  ("--call-relay-ports", "50000-70000"), ("--call-relay-ports", "050000-50499"),
                  ("--call-relay-user-quota", "0")):
        with pytest.raises(SystemExit):
            _setup(tmp_path, *flags)


@pytest.mark.parametrize("quota", ["0", "65536"])
def test_setup_names_the_quotas_whole_range_when_it_refuses_one(tmp_path, capsys, quota):
    with pytest.raises(SystemExit):
        _setup(tmp_path, "--call-relay-user-quota", quota)
    said = capsys.readouterr()
    assert "--call-relay-user-quota must be a whole number from 1 to 65535" in said.out + said.err


def test_an_interactive_setup_asks_for_the_relays_range(tmp_path, monkeypatch):
    answers = iter(["49160-49100", "3000-4000", "52000-52999"])     # backwards, then holding the relay's own port

    def fake_ask(prompt, pal, default=None):
        if prompt.startswith("Public DNS name"):
            return "vault.example.com"
        if prompt.startswith("UDP ports the relay relays on"):
            assert default == "49160-49359"
            return next(answers)
        return default or ""

    monkeypatch.setattr(dv, "ask", fake_ask)
    monkeypatch.setattr(dv, "ask_secret", lambda *a, **k: "Strong-Pass-1234")
    monkeypatch.setattr(dv, "confirm", lambda prompt, pal, default=True: prompt.startswith("Run a call relay"))
    monkeypatch.setattr(dv, "host_primary_ipv4", lambda: None)
    monkeypatch.setattr(dv, "relay_address_guess", lambda host: None)
    cfg = dv.DockVault(dv.Palette(False), root=str(tmp_path))._collect_setup_config(argparse.Namespace())
    assert (cfg["call_relay_min_port"], cfg["call_relay_max_port"]) == (52000, 52999)
    assert next(answers, None) is None                       # each range it cannot take was asked again


def test_status_counts_the_relays_ports_in_use():
    # Two relay sockets of the relay (uid 65534) on ports of its range, one IPv6; a socket of another user in the range
    # (an outgoing port of the host's own) and the relay's listener are not counted.
    udp = UDP.replace("0500000A:C009 00000000:0000 07 00000000:00000000 00:00000000 00000000 65534",
                      "0500000A:C009 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000")
    udp6 = _udp6(("00000000000000000000000000000000:14E9", 0), ("0000000000000000FFFF00000500000A:C00A", 65534))
    assert dv.relay_sockets_in_use({}, udp, udp6) == 2
    assert dv.relay_sockets_in_use({"CALL_RELAY_MIN_PORT": "49161", "CALL_RELAY_MAX_PORT": "49170"}, udp, udp6) == 1
    (used, _off) = dv.call_relay_status_lines(RELAY_ON, udp, udp6)
    assert used == ("2 of its 200 relay ports (49160-49359) in use now: each person in a call holds one for each "
                    "other person, relay address (UDP, TCP) and network of their device.", "grey")
    small = dict(RELAY_ON, CALL_RELAY_MIN_PORT="49160", CALL_RELAY_MAX_PORT="49161")
    assert dv.call_relay_status_lines(small, UDP, "")[0][1] == "yellow"          # 2 of 2
    assert len(dv.call_relay_status_lines(RELAY_ON, None, None)) == 1            # no /proc: the ports not said


@pytest.mark.parametrize("text, span", [
    ("49160-49359", (49160, 49359)), (" 50000 - 50499 ", (50000, 50499)), ("1024-65535", (1024, 65535)),
    ("049160-49359", None), ("49160-049359", None), ("0-49359", None), ("1" * 22 + "-" + "2" * 22, None),
    ("49160-4935900000000000000000", None), ("+49160-49359", None), ("\uff14\uff19\uff11\uff16\uff10-49359", None),
    ("49160", None), ("49359-49160", None), ("1023-2000", None), ("50000-65536", None), ("", None), (None, None),
])
def test_a_port_range_is_read_as_the_relays_script_reads_it(text, span):
    assert dv.relay_port_range(text) == span


def test_status_takes_the_default_range_where_the_relay_does():
    for env in ({"CALL_RELAY_MIN_PORT": "049160"}, {"CALL_RELAY_MAX_PORT": "4" * 22},
                {"CALL_RELAY_MIN_PORT": "50000", "CALL_RELAY_MAX_PORT": "050499"}):
        assert dv.relay_ports(env) == (3478, 49160, 49359), env


@needs_sh
@pytest.mark.parametrize("env, said", [
    ({"CALL_RELAY_MIN_PORT": "3000", "CALL_RELAY_MAX_PORT": "4000"},
     "CALL_RELAY_MIN_PORT-CALL_RELAY_MAX_PORT holds the relay's own port 3478, 49160-49359 used: 3000-4000"),
    ({"CALL_RELAY_PORT": "50100", "CALL_RELAY_MIN_PORT": "50000", "CALL_RELAY_MAX_PORT": "50499"},
     "holds the relay's own port 50100, 49160-49359 used: 50000-50499"),
    ({"CALL_RELAY_PORT": "49200"}, "CALL_RELAY_PORT 49200 is one of the relay ports 49160-49359: set a port outside"),
    ({"CALL_RELAY_PORT": "03478"}, "CALL_RELAY_PORT is not a port from 1024 to 65535, 3478 used: 03478"),
    ({"CALL_RELAY_PORT": "443"}, "CALL_RELAY_PORT is not a port from 1024 to 65535, 3478 used: 443"),
    ({"CALL_RELAY_PORT": "5" * 22}, "3478 used: " + "5" * 22),
])
def test_the_relays_own_port_is_a_port_and_none_of_its_relay_ports(tmp_path, env, said):
    lines, warned = _relay_conf(tmp_path, **env)
    assert said in warned, warned
    written = {line.split("=", 1)[0]: line.split("=", 1)[1] for line in lines if "=" in line}
    used = (int(written["listening-port"]), int(written["min-port"]), int(written["max-port"]))
    assert used[0] == {"50100": 50100, "49200": 49200}.get(env.get("CALL_RELAY_PORT"), 3478)
    assert used[1:] == (49160, 49359)
    # Status reads the same ports from .env, counts in the range the relay uses, and says what it does not take.
    assert dv.relay_ports(env) == used
    first = dv.call_relay_status_lines(dict(RELAY_ON, **env), None, None)[0]
    assert first[1] == "yellow" and str(used[0]) in first[0], first


@needs_sh
def test_a_listening_port_outside_the_range_is_taken_as_set(tmp_path):
    lines, warned = _relay_conf(tmp_path, CALL_RELAY_PORT="50000")
    assert "listening-port=50000" in lines and "min-port=49160" in lines and "used" not in warned
    assert dv.relay_port_problems({"CALL_RELAY_PORT": "50000"}) == ([], 50000, 49160, 49359)
    assert dv.relay_port_problems({}) == ([], 3478, 49160, 49359)


def _relay_log(tmp_path, said, **env):
    """What the relay's container logs when coturn says ``said``: the file's script with a stand-in for coturn."""
    text = RELAY_FILE.read_text(encoding="utf-8")
    script = text[text.index("      - |\n") + len("      - |\n"):text.index("    logging:")]
    script = "\n".join(line[8:] for line in script.splitlines()).replace("$$", "$")
    script = script.replace("/tmp/turnserver.conf", f"{tmp_path}/turnserver.conf").replace("/tmp/said", f"{tmp_path}/said")
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    (tmp_path / "lines").write_text(said, encoding="utf-8")
    stand_in = bindir / "turnserver"
    stand_in.write_text(f'#!/bin/sh\ncat "{tmp_path}/lines"\ncat "{tmp_path}/lines" >&2\n', encoding="utf-8")
    stand_in.chmod(0o755)
    values = {"CALL_TURN_SECRET": "ab" * 16, "CALL_RELAY_HOST": "relay.test", "CALL_RELAY_PORT": "3478",
              "CALL_RELAY_MIN_PORT": "49160", "CALL_RELAY_MAX_PORT": "49359", "CALL_RELAY_USER_QUOTA": "30",
              "CALL_RELAY_EXTERNAL_IP": "", "CALL_RELAY_ALLOWED_PEERS": "", "CALL_RELAY_OWN_ADDRESS": "",
              "KEEP_NO_ADDRESSES": "", **env}
    out = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=30,
                         env={"PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}", **values})
    assert out.returncode == 0, out.stderr[-800:]
    return out.stdout + out.stderr


# As coturn 4.19 writes them: the time with its zone, the level, the words.
AT = "2026-12-24T10:11:%02d.350+0000 "
SAID = (AT % 0 + "INFO Black listing: 203.0.113.0-203.0.113.255\n" + AT % 0 + "INFO Black listing: ::1\n"
        + AT % 1 + "INFO Relay ports initialization done\n"
        + AT % 2 + "ERROR session 001000000000000001: A peer IP 203.0.113.77 denied in the range: "
        "203.0.113.0-203.0.113.255 in server relay.test\n"
        + AT % 3 + "ERROR A peer IP 2001:db8:77::5 denied in the range: 2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\n"
        + AT % 4 + "ERROR check_stun_auth: Cannot find credentials of user <1766620000:4f0c>\n"
        "a line without a time, from 203.0.113.78:4000\n")
NONE_NAMED = (AT % 0 + "INFO Black listing: -\n" + AT % 0 + "INFO Black listing: -\n"
              + AT % 1 + "INFO Relay ports initialization done\n"
              + AT % 2 + "ERROR session 001000000000000001: A peer IP - denied in the range: - in server relay.test\n"
              + AT % 3 + "ERROR A peer IP - denied in the range: -\n"
              + AT % 4 + "ERROR check_stun_auth: Cannot find credentials of user <1766620000:4f0c>\n"
              "a line without a time, from -:4000\n")


@needs_sh
@pytest.mark.parametrize("value", ["true", "TRUE", " yes ", "1", "on"])
def test_in_a_vault_that_keeps_no_addresses_the_relays_log_names_none(tmp_path, value):
    # Both outputs, both families; the time of each line and the rest of its words stay as they were.
    assert _relay_log(tmp_path, SAID, KEEP_NO_ADDRESSES=value) == NONE_NAMED * 2


def test_the_relay_takes_the_setting_however_the_vault_does():
    """The vault reads a setting's name in any case; Compose hands the relay what the name it is asked for holds."""
    text = RELAY_FILE.read_text(encoding="utf-8")
    assert "KEEP_NO_ADDRESSES: ${KEEP_NO_ADDRESSES:-${keep_no_addresses:-}}\n" in text


@needs_sh
@pytest.mark.parametrize("value", ["", "false", "no", "0"])
def test_as_shipped_the_relays_log_is_coturns_own(tmp_path, value):
    assert _relay_log(tmp_path, SAID, KEEP_NO_ADDRESSES=value) == SAID * 2
    assert not (tmp_path / "said").exists()
