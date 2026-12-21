"""A small TURN client (RFC 8656 over UDP, with the long-term credential the relay's shared secret makes) for the
tests that run the call relay's own configuration in its pinned image (tests/test_call_relay_docker.py).

Only what those tests ask of a relay: allocate, ask permission for a peer, send to it, refresh or free an
allocation, and read an answer's error code. Standard library only.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
import socket
import struct

MAGIC = 0x2112A442

ALLOCATE, REFRESH, SEND, DATA_METHOD, CREATE_PERMISSION = 0x0003, 0x0004, 0x0006, 0x0007, 0x0008
SUCCESS_CLASS, ERROR_CLASS, INDICATION_CLASS = 0x0100, 0x0110, 0x0010

USERNAME, MESSAGE_INTEGRITY, ERROR_CODE, LIFETIME = 0x0006, 0x0008, 0x0009, 0x000D
XOR_PEER_ADDRESS, DATA, REALM, NONCE = 0x0012, 0x0013, 0x0014, 0x0015
XOR_RELAYED_ADDRESS, REQUESTED_ADDRESS_FAMILY, REQUESTED_TRANSPORT = 0x0016, 0x0017, 0x0019


def rest_credential(secret: str, username: str) -> str:
    """The password of a TURN REST name: base64 of its HMAC-SHA1 under the shared secret (app/core/calls.py)."""
    return base64.b64encode(hmac.new(secret.encode(), username.encode(), hashlib.sha1).digest()).decode()


def _attr(kind: int, value: bytes) -> bytes:
    return struct.pack("!HH", kind, len(value)) + value + b"\0" * (-len(value) % 4)


def _xor_address(address: str, port: int, tid: bytes) -> bytes:
    ip = ipaddress.ip_address(address)
    xport = port ^ (MAGIC >> 16)
    if ip.version == 4:
        return struct.pack("!BBH", 0, 1, xport) + struct.pack("!I", int(ip) ^ MAGIC)
    key = struct.pack("!I", MAGIC) + tid
    return struct.pack("!BBH", 0, 2, xport) + bytes(a ^ b for a, b in zip(ip.packed, key))


def _read_xor_address(value: bytes, tid: bytes):
    family, xport = value[1], struct.unpack("!H", value[2:4])[0]
    port = xport ^ (MAGIC >> 16)
    if family == 1:
        return str(ipaddress.IPv4Address(struct.unpack("!I", value[4:8])[0] ^ MAGIC)), port
    key = struct.pack("!I", MAGIC) + tid
    return str(ipaddress.IPv6Address(bytes(a ^ b for a, b in zip(value[4:20], key)))), port


def _parse(data: bytes):
    kind, length, magic = struct.unpack("!HHI", data[:8])
    if magic != MAGIC:
        raise ValueError("not a STUN message")
    tid, attrs, at = data[8:20], {}, 20
    while at + 4 <= 20 + length:
        a, n = struct.unpack("!HH", data[at:at + 4])
        attrs.setdefault(a, data[at + 4:at + 4 + n])
        at += 4 + n + (-n % 4)
    return kind, tid, attrs


class Answer:
    """One answer of the relay: ``ok``, ``code`` and ``reason`` (an error's), the relayed address and the lifetime
    it granted (an allocation's)."""

    def __init__(self, kind, tid, attrs):
        self.ok = (kind & ERROR_CLASS) == SUCCESS_CLASS
        self.code, self.reason = None, ""
        if ERROR_CODE in attrs:
            v = attrs[ERROR_CODE]
            self.code = (v[2] & 0x7) * 100 + v[3]
            self.reason = v[4:].decode("utf-8", "replace")
        self.relayed = _read_xor_address(attrs[XOR_RELAYED_ADDRESS], tid) if XOR_RELAYED_ADDRESS in attrs else None
        self.lifetime = struct.unpack("!I", attrs[LIFETIME])[0] if LIFETIME in attrs else None

    def __repr__(self):
        return (f"Answer(ok={self.ok}, code={self.code}, reason={self.reason!r}, relayed={self.relayed}, "
                f"lifetime={self.lifetime})")


class TurnClient:
    """One allocation's client, from its own UDP socket (the relay keys an allocation by the client's address)."""

    def __init__(self, server: str, port: int, username: str, password: str, *, timeout: float = 2.0):
        self.server = (server, port)
        self.username, self.password = username.encode(), password.encode()
        self.realm = self.nonce = None
        self.timeout = timeout
        self.sock = self._socket()
        self.relayed = None
        self.moved = False             # started again from another socket (allocate)

    def _socket(self):
        sock = socket.socket(socket.AF_INET6 if ":" in self.server[0] else socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        return sock

    def close(self):
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _message(self, method: int, attrs: bytes, tid: bytes) -> bytes:
        if self.nonce is not None:
            attrs += _attr(USERNAME, self.username) + _attr(REALM, self.realm) + _attr(NONCE, self.nonce)
            head = struct.pack("!HHI", method, len(attrs) + 24, MAGIC) + tid
            key = hashlib.md5(b":".join([self.username, self.realm, self.password])).digest()
            attrs += _attr(MESSAGE_INTEGRITY, hmac.new(key, head + attrs, hashlib.sha1).digest())
        return struct.pack("!HHI", method, len(attrs), MAGIC) + tid + attrs

    def _ask(self, method: int, attrs_for) -> Answer:
        """Send a request (its attributes made by ``attrs_for(transaction id)``) and read its answer. A first try
        without a nonce, or with one gone stale, is answered 401 or 438 with a nonce, and tried once more."""
        answer = None
        for _ in range(2):
            tid = os.urandom(12)
            message = self._message(method, attrs_for(tid), tid)
            for _attempt in range(3):
                self.sock.sendto(message, self.server)
                try:
                    while True:
                        kind, got, found = _parse(self.sock.recvfrom(65535)[0])
                        if got == tid:
                            break
                    break
                except socket.timeout:
                    continue
            else:
                raise TimeoutError(f"no answer from the relay at {self.server}")
            answer = Answer(kind, got, found)
            if answer.code in (401, 438) and NONCE in found:
                self.realm, self.nonce = found.get(REALM, self.realm), found[NONCE]
                continue
            return answer
        return answer

    def allocate(self, lifetime=None, *, ipv6: bool = False) -> Answer:
        """An allocation (a relayed address of IPv6 with ``ipv6``), for ``lifetime`` seconds when given."""
        attrs = _attr(REQUESTED_TRANSPORT, bytes([17, 0, 0, 0]))
        if ipv6:
            attrs += _attr(REQUESTED_ADDRESS_FAMILY, bytes([2, 0, 0, 0]))
        if lifetime is not None:
            attrs += _attr(LIFETIME, struct.pack("!I", lifetime))
        answer = self._ask(ALLOCATE, lambda tid: attrs)
        if answer.code == 437 and self.relayed is None:
            # Allocation Mismatch to a client that holds none: the system gave this socket the port of an allocation
            # freed a moment ago, and the relay keeps that address and port to the ended allocation for about a second.
            # A browser starts again from another socket; so does this, once.
            self.moved = True
            self.sock.close()
            self.sock = self._socket()
            answer = self._ask(ALLOCATE, lambda tid: attrs)
        if answer.ok:
            self.relayed = answer.relayed
        return answer

    def refresh(self, lifetime: int) -> Answer:
        return self._ask(REFRESH, lambda tid: _attr(LIFETIME, struct.pack("!I", lifetime)))

    def permit(self, peer: str) -> Answer:
        """CreatePermission for ``peer``: refused 403 for an address the relay may not reach."""
        return self._ask(CREATE_PERMISSION, lambda tid: _attr(XOR_PEER_ADDRESS, _xor_address(peer, 9, tid)))

    def send(self, peer: str, port: int, payload: bytes) -> None:
        """A Send indication: the relay passes ``payload`` to ``peer`` from the allocation's address (only after a
        permission for that peer)."""
        tid = os.urandom(12)
        attrs = _attr(XOR_PEER_ADDRESS, _xor_address(peer, port, tid)) + _attr(DATA, payload)
        self.sock.sendto(struct.pack("!HHI", SEND | INDICATION_CLASS, len(attrs), MAGIC) + tid + attrs,
                         self.server)

    def receive(self):
        """The next packet the relay passes on from a peer (a Data indication): ((peer address, port), data).
        TimeoutError when none comes within the socket's timeout."""
        while True:
            try:
                raw = self.sock.recv(65535)
            except socket.timeout:
                raise TimeoutError("nothing was relayed") from None
            kind, tid, attrs = _parse(raw)
            if kind == DATA_METHOD | INDICATION_CLASS and DATA in attrs and XOR_PEER_ADDRESS in attrs:
                return _read_xor_address(attrs[XOR_PEER_ADDRESS], tid), attrs[DATA]
