"""Which key exchange a default TLS client negotiates with the vault's own HTTPS, run as a program:

    python -B -m app.core.tls_probe [--host HOST] [--port PORT] [--timeout SECONDS]

It prints one JSON object as its last line, which `dockvault.py status` reads:

* ``serves_tls``: whether the port answered a TLS ClientHello with TLS. False when it answered with
  HTTP, which is the vault serving plain HTTP behind a reverse proxy (API_USE_HTTPS off): HTTPS then
  ends at the proxy, and the proxy decides the key exchange.
* ``tls_version``, ``group``, ``group_id``: the protocol and the key exchange group the server chose.
* ``hybrid``: whether that group is a post-quantum hybrid (ML-KEM with a classical curve).
* ``hello_retry``: the group the server asked for in a HelloRetryRequest, if it sent one.
* ``client_openssl``: the OpenSSL that wrote the ClientHello. OpenSSL added the hybrid groups in 3.5;
  an older one neither offers nor serves them.

The client is the standard library's default one (ssl.create_default_context()), with nothing set:
OpenSSL decides the groups it offers, as it does in the server. Since OpenSSL 3.5 that client offers
X25519MLKEM768 first, as current browsers do.

Python before 3.15 cannot report the group a connection negotiated. The server names it in its first
message, though, which TLS sends in the clear: the ServerHello's key_share extension in TLS 1.3, the
ServerKeyExchange in TLS 1.2. So this module lets the default client write its ClientHello, reads the
server's reply up to that message, and reads the group from the bytes. It stops there. Nothing is sent
after the hello and no certificate is relied on, because only the key exchange is asked.

Standard library only, so a check costs a Python start-up and one local connection.
"""
import argparse
import json
import os
import socket
import ssl
import sys
import time

# The TLS Supported Groups registry (IANA), by code point, in OpenSSL's spelling of each name.
GROUP_NAMES = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001A: "brainpoolP256r1",
    0x001B: "brainpoolP384r1",
    0x001C: "brainpoolP512r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x001F: "brainpoolP256r1tls13",
    0x0020: "brainpoolP384r1tls13",
    0x0021: "brainpoolP512r1tls13",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0103: "ffdhe6144",
    0x0104: "ffdhe8192",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}

# ML-KEM combined with a classical curve (RFC 10024). A recording of a session that used one of these
# cannot be decrypted later unless both ML-KEM and the curve are broken.
HYBRID_GROUPS = frozenset({0x11EB, 0x11EC, 0x11ED})

VERSION_NAMES = {0x0301: "TLSv1", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}

# A ServerHello whose random is this value is a HelloRetryRequest (RFC 9846, section 4.1.3).
_HELLO_RETRY_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

_HANDSHAKE, _ALERT, _CHANGE_CIPHER_SPEC, _APPLICATION_DATA = 0x16, 0x15, 0x14, 0x17
_SERVER_HELLO, _SERVER_KEY_EXCHANGE, _SERVER_HELLO_DONE = 2, 12, 14
# Extension types, two bytes on the wire (RFC 8446, section 4.2). Written in two hex digits: in this code a constant
# of four hex digits names an advisory lock class, and a test reads every one as such.
_SUPPORTED_VERSIONS, _KEY_SHARE = 0x2B, 0x33


class _Short(Exception):
    """A message ended before a field it must carry."""


def group_name(group_id):
    """The registry name of a group code point, or its hexadecimal value when the registry has none here."""
    if group_id is None:
        return None
    return GROUP_NAMES.get(group_id, "0x%04x" % group_id)


def _take(body, at, count):
    if at + count > len(body):
        raise _Short()
    return body[at:at + count], at + count


def _server_hello(body):
    """(version, cipher suite, key share group, is a HelloRetryRequest) of one ServerHello message body."""
    legacy_version, at = _take(body, 0, 2)
    random, at = _take(body, at, 32)
    session_id_length, at = _take(body, at, 1)
    _, at = _take(body, at, session_id_length[0])
    cipher, at = _take(body, at, 2)
    _, at = _take(body, at, 1)                                  # legacy_compression_method
    version = int.from_bytes(legacy_version, "big")
    group = None
    if at < len(body):
        extensions_length, at = _take(body, at, 2)
        extensions, _ = _take(body, at, int.from_bytes(extensions_length, "big"))
        pos = 0
        while pos < len(extensions):
            kind, pos = _take(extensions, pos, 2)
            length, pos = _take(extensions, pos, 2)
            data, pos = _take(extensions, pos, int.from_bytes(length, "big"))
            kind = int.from_bytes(kind, "big")
            if kind == _SUPPORTED_VERSIONS:
                version = int.from_bytes(_take(data, 0, 2)[0], "big")
            elif kind == _KEY_SHARE:
                # A ServerHello carries {group, key_exchange}; a HelloRetryRequest only the group. The
                # group comes first in both.
                group = int.from_bytes(_take(data, 0, 2)[0], "big")
    return version, int.from_bytes(cipher, "big"), group, random == _HELLO_RETRY_RANDOM


def _answer(version, cipher, group, hello_retry):
    return {"answer": "tls", "tls_version": VERSION_NAMES.get(version, "0x%04x" % version),
            "cipher_suite": "0x%04x" % cipher, "group": group_name(group), "group_id": group,
            "hybrid": group in HYBRID_GROUPS, "hello_retry": group_name(hello_retry)}


def read_server_flight(data):
    """What the server's first bytes say about the key exchange, or None while more bytes are needed.

    The answer is a dict whose ``answer`` is:

    * ``tls``: the server chose a key exchange, described by ``tls_version``, ``group`` (None for a
      TLS 1.2 exchange with no named group: RSA key transport, or finite-field Diffie-Hellman with
      explicit parameters), ``group_id``, ``hybrid``, ``hello_retry`` and ``cipher_suite``;
    * ``alert``: the server ended the handshake, ``alert`` its description code (40 is
      handshake_failure: for example no group in common);
    * ``http``: the server answered in HTTP, so it does not serve TLS on this port;
    * ``not-tls``: the server answered with something that is neither;
    * ``malformed``: a TLS record or message that cannot be read.
    """
    data = bytes(data)
    if data[:5] == b"HTTP/":
        return {"answer": "http"}
    if len(data) < 5 and b"HTTP/".startswith(data):
        return None
    if data and data[0] not in (_HANDSHAKE, _ALERT, _CHANGE_CIPHER_SPEC, _APPLICATION_DATA):
        return {"answer": "not-tls"}
    handshake = b""
    read = 0                      # how far into `handshake` whole messages have been read
    hello_retry = None
    pending = None                # a TLS 1.2 ServerHello waiting for its ServerKeyExchange
    at = 0
    try:
        while at + 5 <= len(data):
            content_type = data[at]
            if data[at + 1] != 0x03:
                return {"answer": "not-tls"}
            length = int.from_bytes(data[at + 3:at + 5], "big")
            if at + 5 + length > len(data):
                return None
            fragment = data[at + 5:at + 5 + length]
            at += 5 + length
            if content_type == _ALERT:
                return {"answer": "alert", "alert": fragment[1] if len(fragment) > 1 else None}
            if content_type == _CHANGE_CIPHER_SPEC:
                continue
            if content_type != _HANDSHAKE:
                # Encrypted records before the server chose a key exchange: nothing here can be read.
                return {"answer": "malformed"}
            handshake += fragment
            while read + 4 <= len(handshake):
                message_type = handshake[read]
                message_length = int.from_bytes(handshake[read + 1:read + 4], "big")
                if read + 4 + message_length > len(handshake):
                    break
                body = handshake[read + 4:read + 4 + message_length]
                read += 4 + message_length
                if message_type == _SERVER_HELLO:
                    version, cipher, group, is_retry = _server_hello(body)
                    if is_retry:
                        hello_retry = group
                        continue
                    if version >= 0x0304:
                        return _answer(version, cipher, group, hello_retry)
                    pending = (version, cipher)
                elif pending and message_type == _SERVER_KEY_EXCHANGE:
                    # ECDHE parameters start with curve_type 3 (named_curve) and the group.
                    named = len(body) >= 3 and body[0] == 3
                    return _answer(pending[0], pending[1], int.from_bytes(body[1:3], "big") if named else None, None)
                elif pending and message_type == _SERVER_HELLO_DONE:
                    return _answer(pending[0], pending[1], None, None)
    except _Short:
        return {"answer": "malformed"}
    return None


def probe(host, port, timeout=10.0, context=None):
    """Connect to host:port with a default client, and read the server's key exchange (read_server_flight).

    Returns the answer, or {"answer": "closed"} when the server closed the connection first, or
    {"answer": "timeout"} when it sent too little in time. Connection errors (OSError) are the caller's."""
    context = context if context is not None else ssl.create_default_context()
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = context.wrap_bio(incoming, outgoing, server_hostname="localhost")
    received = b""
    feeding = True                # the client keeps answering the server (a HelloRetryRequest needs a reply)
    deadline = time.monotonic() + timeout
    with socket.create_connection((host, port), timeout=timeout) as sock:
        while True:
            if feeding:
                try:
                    client.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                except ssl.SSLError:
                    # A certificate this client does not trust, after the hello: the server's flight is still
                    # arriving, and only its bytes are read from here on.
                    feeding = False
                pending = outgoing.read()
                if pending and feeding:
                    sock.sendall(pending)
            left = deadline - time.monotonic()
            if left <= 0:
                return {"answer": "timeout"}
            sock.settimeout(left)
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                return {"answer": "timeout"}
            if not chunk:
                return read_server_flight(received) or {"answer": "closed"}
            received += chunk
            answer = read_server_flight(received)
            if answer is not None:
                return answer
            if feeding:
                incoming.write(chunk)


def _truthy(value):
    return (value or "").strip().lower() in ("1", "true", "yes", "on", "t", "y")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m app.core.tls_probe", description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=None,
                        help="the port to probe (the web server's own, API_PORT, by default)")
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)
    port = args.port if args.port is not None else int((os.getenv("API_PORT") or "8000").strip() or "8000")
    report = {"ok": True, "host": args.host, "port": port, "client_openssl": ssl.OPENSSL_VERSION,
              "api_use_https": _truthy(os.getenv("API_USE_HTTPS")),
              "trusted_proxies": bool((os.getenv("TRUSTED_PROXIES") or "").strip())}
    try:
        answer = probe(args.host, port, timeout=args.timeout)
    except OSError as exc:
        report.update(ok=False, error="could not connect to %s:%s (%s)" % (args.host, port, type(exc).__name__))
    else:
        report.update(answer)
        report["serves_tls"] = {"tls": True, "alert": True, "http": False}.get(answer["answer"])
    print(json.dumps(report, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    from app.core import host_process
    host_process.goes_first()
    sys.exit(main())
