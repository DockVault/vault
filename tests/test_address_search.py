"""The search the running-vault test relies on (tests/_address_search.py) finds an address in every form it claims to,
and nothing in what holds none: a search that misses would let that test pass with addresses kept."""
import base64
import gzip
import hashlib
import ipaddress
import os
import zlib

import pytest

from _address_search import Search

pytestmark = pytest.mark.unit

V4, V6 = "45.167.189.203", "2a0d:3344:5566:7788:99aa:bbcc:ddee:ff12"


def _written(address):
    """Every way the address is written into something kept, beside other content, and the form each is found as."""
    ip = ipaddress.ip_address(address)
    v4 = ip.version == 4
    network = "45.167.189.0/24" if v4 else "2a0d:3344:5566:7788::/64"
    wide = "45.167.189.0/24" if v4 else "2a0d:3344:5566::/48"
    subject = address if v4 else network
    out = [("text", address), ("text", address.upper()), ("part of it", network), ("part of it", wide),
           ("hexadecimal", ip.packed.hex()), ("hexadecimal", "\\x" + address.encode().hex().upper()),
           ("hexadecimal", network.encode().hex()), ("number", str(int(ip))),
           ("digest", hashlib.sha256(subject.encode()).hexdigest()), ("digest", hashlib.md5(address.encode()).hexdigest()),
           ("digest", hashlib.sha1(subject.encode()).hexdigest()[:16]),
           ("base64", base64.b64encode(ip.packed).decode()), ("base64", base64.urlsafe_b64encode(ip.packed).decode())]
    for before in ("", "a", "ab", "abc", "abcd"):
        out.append(("base64", base64.b64encode(f'{before}{address}", "x": 1'.encode()).decode()))
        out.append(("base64", base64.urlsafe_b64encode(f"{before}{network}|".encode()).decode()))
    return out


@pytest.mark.parametrize("address", [V4, V6])
def test_each_form_is_found(address):
    search = Search({"planted": address, "another": "91.122.133.144"})
    for kind, written in _written(address):
        found = search.found(b"x" * 500 + b'{"k": "' + written.encode() + b'"}' + os.urandom(50))
        assert list(found) == ["planted"], (kind, written)
        assert kind in {k for k, _ in found["planted"]}, (kind, written, found)


def test_the_bytes_of_an_ipv6_address_and_a_compressed_file_are_found():
    search = Search({"planted": V6})
    assert search.found(b"\0\1" + ipaddress.ip_address(V6).packed + b"\2")["planted"][0][0] == "bytes"
    line = f"2026-01-01 from {V6}\n".encode() * 30
    for packed in (gzip.compress(line), zlib.compress(line)):
        assert V6.encode() not in packed and "text" in {k for k, _ in search.found(packed)["planted"]}


def test_what_holds_none_gives_nothing():
    search = Search({"v4": V4, "v6": V6})
    other = b"45.167.18.203 145.167.18.9 2a0d:3344:5567:7788::1 v0.41.0 12:45:16 " + os.urandom(400000).hex().encode()
    assert search.found(other) == {} and search.found(b"") == {} and search.found(b"\x1f\x8bnot one") == {}
    assert search.found(base64.b64encode(os.urandom(400000))) == {}
