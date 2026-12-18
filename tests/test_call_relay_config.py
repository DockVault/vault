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
UDP6 = """  sl  local_address                         remote_address                        st tx_queue
  1: 00000000000000000000000000000000:14E9 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000
  2: 0000000000000000FFFF00000500000A:007B 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000
  3: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000
"""
RELAY_ON = {"CALL_RELAY": "on", "CALL_RELAY_HOST": "vault.example.com"}


def test_the_listeners_on_the_relays_own_address_are_read_from_proc():
    # Bound to it, to every IPv4 address, to every address of an IPv6 socket, or to it as an IPv4-mapped address; not
    # a loopback socket, another address, the IPv6 loopback, or a socket connected to one peer.
    assert dv.udp_ports_listening_on("10.0.0.5", UDP, UDP6) == [68, 123, 3478, 5353, 49160, 49161]
    assert dv.udp_ports_listening_on("10.0.0.6", UDP, "") == [68, 514]
    assert dv.describe_udp_ports([68, 3478, 49160, 49161], {}) == (
        "3478 (the relay), 2 in the relay's range 49160-49359 (its connections), 68")
    assert dv.describe_udp_ports([], {}) == "nothing"


def test_status_says_whether_the_relay_reaches_its_own_address_and_what_listens_there():
    assert dv.call_relay_status_lines({}, UDP, UDP6) == []                          # no relay, nothing said
    (off,) = dv.call_relay_status_lines(RELAY_ON, UDP, UDP6)
    assert "cannot reach each other" in off[0] and "CALL_RELAY_OWN_ADDRESS is not set" in off[0]
    own, listening = dv.call_relay_status_lines(dict(RELAY_ON, CALL_RELAY_OWN_ADDRESS="10.0.0.5"), UDP, UDP6)
    assert "relays to this host's own address 10.0.0.5 over UDP" in own[0]
    assert listening == ("UDP listening on 10.0.0.5 now (reachable through the relay): 3478 (the relay), 2 in the "
                         "relay's range 49160-49359 (its connections), 68, 123, 5353.", "yellow")
    only_relay = UDP.splitlines()[:2] + UDP.splitlines()[4:6]
    assert dv.call_relay_status_lines(dict(RELAY_ON, CALL_RELAY_OWN_ADDRESS="10.0.0.5"), "\n".join(only_relay),
                                      "")[1][1] == "grey"
    assert len(dv.call_relay_status_lines(dict(RELAY_ON, CALL_RELAY_OWN_ADDRESS="10.0.0.5"), None, None)) == 1
    (bad,) = dv.call_relay_status_lines(dict(RELAY_ON, CALL_RELAY_OWN_ADDRESS="127.0.0.1"), UDP, UDP6)
    assert bad[1] == "red" and "not used" in bad[0]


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


def test_an_unattended_setup_allows_the_relays_own_address_only_when_named(tmp_path, monkeypatch, capsys):
    assert _setup(tmp_path)["call_relay_own_address"] is None
    assert "--call-relay-own-address auto" in capsys.readouterr().out
    cfg = _setup(tmp_path, "--call-relay-own-address", "10.0.0.5")
    assert cfg["call_relay_own_address"] == "10.0.0.5"
    assert "CALL_RELAY_OWN_ADDRESS=10.0.0.5" in "\n".join(dv.build_env_lines(cfg))
    monkeypatch.setattr(dv, "host_primary_ipv4", lambda: "10.0.0.7")
    assert _setup(tmp_path, "--call-relay-own-address", "auto")["call_relay_own_address"] == "10.0.0.7"
    for wrong in ("127.0.0.1", "10.0.0.0-10.0.0.9", "vault.example.com"):
        with pytest.raises(SystemExit):
            _setup(tmp_path, "--call-relay-own-address", wrong)
    monkeypatch.setattr(dv, "host_primary_ipv4", lambda: None)
    with pytest.raises(SystemExit):
        _setup(tmp_path, "--call-relay-own-address", "auto")


@pytest.mark.parametrize("yes", [True, False])
def test_an_interactive_setup_shows_what_listens_and_offers_the_primary_address(tmp_path, monkeypatch, capsys, yes):
    asked = []

    def fake_ask(prompt, pal, default=None):
        if prompt.startswith("Public DNS name"):
            return "vault.example.com"
        if prompt.startswith("This host's address the relay works on"):
            return default
        return default or ""

    def fake_confirm(prompt, pal, default=True):
        if prompt.startswith("Run a call relay"):
            return True
        if prompt.startswith("Let two people who both hide"):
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
    assert asked == [True]                                     # yes by default, an address having been found
    assert cfg["call_relay_own_address"] == ("10.0.0.5" if yes else None)
    assert "UDP listening on 10.0.0.5 now: 3478 (the relay)" in capsys.readouterr().out
