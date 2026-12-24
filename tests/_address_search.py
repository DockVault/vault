"""Look for an address in anything a vault kept: its text, the network it is in, and the other ways its bytes are
written (hexadecimal, base64 at each of its three alignments, a number, a plain digest). Used by the test that lives a
day in a running vault and then searches it (tests/test_keep_no_addresses_live.py); tests/test_address_search.py checks
each form here.

A keyed stand-in is not among the forms: it is the point of the switch that nothing kept can be led back to an address.
A plain digest is: whoever holds one tries every IPv4 address in minutes.
"""
import base64
import gzip
import hashlib
import ipaddress
import zlib


def _base64(raw: bytes, least: int = 6) -> set:
    """The characters of base64 that depend on ``raw`` alone, wherever it begins inside what was encoded, in both
    alphabets; those shorter than ``least`` characters are left out (they turn up by chance)."""
    out = set()
    for before, skip in ((0, 0), (1, 2), (2, 3)):
        whole = (before + len(raw)) * 8 // 6
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            core = encode(b"\0" * before + raw)[skip:whole]
            if len(core) >= least:
                out.add(core)
    return out


def _hex(raw: bytes) -> set:
    return {raw.hex().encode(), raw.hex().upper().encode()}


def forms(address: str) -> dict:
    """{what it is: the byte strings to look for} of one address."""
    ip = ipaddress.ip_address(address)
    text = str(ip)
    texts = {text, text.upper(), ip.exploded}
    if ip.version == 4:
        part = ".".join(text.split(".")[:3]) + "."                        # its /24, also as the start of any of it
        wide = text
        parts = {part}
        packed_parts = set()
    else:
        groups = ip.exploded.split(":")
        short = [format(int(g, 16), "x") for g in groups]
        part = ":".join(short[:3]) + ":"                                  # its /48, and so its /64
        parts = {part, part.upper(), ":".join(groups[:3]) + ":"}
        wide = f"{ipaddress.ip_network((int(ip) >> 64 << 64, 64))}"
        packed_parts = {ip.packed[:8]}
    out = {"text": {t.encode() for t in texts}, "part of it": {p.encode() for p in parts}}
    out["hexadecimal"] = _hex(ip.packed)
    out["base64"] = _base64(ip.packed) | {base64.b64encode(ip.packed), base64.urlsafe_b64encode(ip.packed)}
    for t in texts | parts:
        out["hexadecimal"] |= _hex(t.encode())
        out["base64"] |= _base64(t.encode())
    for p in packed_parts:
        out["hexadecimal"] |= _hex(p)
        out["base64"] |= _base64(p)
    out["number"] = {str(int(ip)).encode()}
    out["digest"] = set()
    for t in {text, ip.exploded, wide}:
        for digest in (hashlib.md5, hashlib.sha1, hashlib.sha256):
            out["digest"] |= _hex(digest(t.encode(), usedforsecurity=False).digest()[:8])
    if ip.version == 6:
        out["bytes"] = {ip.packed, ip.packed[:8]}                         # four bytes alone turn up by chance
    return out


def opened(data: bytes) -> bytes:
    """``data``, and after it what it holds when it is one compressed file (gzip or zlib)."""
    try:
        if data[:2] == b"\x1f\x8b":
            return data + b"\n" + gzip.decompress(data)
        if data[:1] == b"\x78":
            return data + b"\n" + zlib.decompress(data)
    except Exception:  # noqa: BLE001 -- not one after all
        pass
    return data


class Search:
    """Looks for the addresses of ``planted`` ({a name: an address}) in what was kept."""

    def __init__(self, planted: dict):
        self.forms = {name: forms(address) for name, address in planted.items()}

    def found(self, data: bytes) -> dict:
        """{a planted address's name: [(the form it was found in, the text around it), ...]}: nothing when none is
        there."""
        data = opened(data)
        out = {}
        for name, kinds in self.forms.items():
            for kind, needles in kinds.items():
                for needle in sorted(needles):
                    at = data.find(needle)
                    if at >= 0:
                        out.setdefault(name, []).append((kind, data[max(0, at - 80):at + len(needle) + 60]))
                        break
        return out
