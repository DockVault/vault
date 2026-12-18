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
