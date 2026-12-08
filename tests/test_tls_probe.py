"""The TLS probe reads the key exchange a server chose from the server's first bytes.

`dockvault.py status` reports which group a default client negotiates with the vault's own HTTPS, and
Python before 3.15 cannot say: app.core.tls_probe reads it from the ServerHello (TLS 1.3) or the
ServerKeyExchange (TLS 1.2), which travel in the clear. These tests hold that reader to bytes a real
server sent (tests/fixtures/tls/server-first-flights.json, recorded from OpenSSL 3.5.9: the hybrid
X25519MLKEM768, two classical groups, a HelloRetryRequest, TLS 1.2 and a refusal), to every prefix
of those bytes (an answer is never given early, nor changed by more bytes), and to records that are
cut or not TLS at all. Then the probe runs against live servers on this machine's loopback, whose
groups are set so that the answer is known in advance, including one that has to ask the client
again (a HelloRetryRequest) before it answers.
"""

import base64
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from app.core import tls_probe

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
FLIGHTS = json.loads((Path(__file__).resolve().parent / "fixtures" / "tls" / "server-first-flights.json")
                     .read_text(encoding="utf-8"))["flights"]

# What each recorded flight says, written out by hand rather than computed.
EXPECTED = {
    "default": {"answer": "tls", "tls_version": "TLSv1.3", "cipher_suite": "0x1302", "group": "X25519MLKEM768",
                "group_id": 0x11EC, "hybrid": True, "hello_retry": None},
    "x25519-only": {"answer": "tls", "tls_version": "TLSv1.3", "cipher_suite": "0x1302", "group": "x25519",
                    "group_id": 0x001D, "hybrid": False, "hello_retry": None},
    "secp384r1-only": {"answer": "tls", "tls_version": "TLSv1.3", "cipher_suite": "0x1302", "group": "secp384r1",
                       "group_id": 0x0018, "hybrid": False, "hello_retry": None},
    "hello-retry": {"answer": "tls", "tls_version": "TLSv1.3", "cipher_suite": "0x1302", "group": "X25519MLKEM768",
                    "group_id": 0x11EC, "hybrid": True, "hello_retry": "X25519MLKEM768"},
    "tls12": {"answer": "tls", "tls_version": "TLSv1.2", "cipher_suite": "0xc02b", "group": "x25519",
              "group_id": 0x001D, "hybrid": False, "hello_retry": None},
    "no-common-group": {"answer": "alert", "alert": 40},
}


def _flight(name):
    return base64.b64decode(FLIGHTS[name]["server_bytes"])


def test_every_recorded_flight_is_expected():
    assert set(FLIGHTS) == set(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_the_reader_names_what_the_recorded_server_chose(name):
    assert tls_probe.read_server_flight(_flight(name)) == EXPECTED[name]


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_no_prefix_of_a_flight_answers_anything_else(name):
    data = _flight(name)
    first = next(cut for cut in range(len(data) + 1) if tls_probe.read_server_flight(data[:cut]) is not None)
    for cut in range(first, len(data) + 1):
        assert tls_probe.read_server_flight(data[:cut]) == EXPECTED[name], cut
    # Control: the reader waited for more than a record header, so the prefixes before `first` were waits.
    assert first > 5


def test_the_hello_retry_flight_holds_a_retry_and_then_a_hello():
    # The recorded server answered the first ClientHello with a HelloRetryRequest for the hybrid group, and
    # the second with a ServerHello for it: the reader must skip the first, not stop at it.
    data = _flight("hello-retry")
    first_record = data[:5 + int.from_bytes(data[3:5], "big")]
    assert tls_probe._HELLO_RETRY_RANDOM in first_record
    assert tls_probe.read_server_flight(first_record) is None
    # Control: the recording's other flights hold no retry at all.
    assert all(tls_probe._HELLO_RETRY_RANDOM not in _flight(other) for other in EXPECTED if other != "hello-retry")


def _server_hello(group, version=0x0304, random=b"\x07" * 32):
    share = group.to_bytes(2, "big") + (2).to_bytes(2, "big") + b"\xaa\xbb"
    extensions = (tls_probe._SUPPORTED_VERSIONS.to_bytes(2, "big") + b"\x00\x02" + version.to_bytes(2, "big")
                  + tls_probe._KEY_SHARE.to_bytes(2, "big") + len(share).to_bytes(2, "big") + share)
    body = (b"\x03\x03" + random + b"\x00" + b"\x13\x02" + b"\x00"
            + len(extensions).to_bytes(2, "big") + extensions)
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message


@pytest.mark.parametrize("group, name, hybrid", [
    (0x11EB, "SecP256r1MLKEM768", True),
    (0x11EC, "X25519MLKEM768", True),
    (0x11ED, "SecP384r1MLKEM1024", True),
    (0x0201, "MLKEM768", False),          # pure ML-KEM is post-quantum but not a hybrid
    (0x0202, "MLKEM1024", False),
    (0x0019, "secp521r1", False),
    (0x1234, "0x1234", False),            # a code point this module has no name for
])
def test_groups_are_named_and_only_the_hybrids_are_hybrid(group, name, hybrid):
    answer = tls_probe.read_server_flight(_server_hello(group))
    assert (answer["group"], answer["group_id"], answer["hybrid"]) == (name, group, hybrid)


def test_a_reply_in_http_is_not_tls():
    assert tls_probe.read_server_flight(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n") == {"answer": "http"}
    # Control: fewer than five bytes of it are still only a start.
    assert tls_probe.read_server_flight(b"HTTP") is None


@pytest.mark.parametrize("data, answer", [
    (b"SSH-2.0-server\r\n", "not-tls"),
    (b"\x16\x02\x00\x00\x01\x00", "not-tls"),                      # a record version that is not 3.x
    (b"\x17\x03\x03\x00\x02\x00\x00", "malformed"),                 # encrypted bytes before any ServerHello
    # A ServerHello whose message is complete but too short for its own fields.
    (b"\x16\x03\x03\x00\x08\x02\x00\x00\x04\x03\x03\x00\x00", "malformed"),
])
def test_bytes_that_are_not_a_server_flight(data, answer):
    assert tls_probe.read_server_flight(data)["answer"] == answer


def test_a_tls12_exchange_without_a_named_group_has_no_group():
    hello = bytearray(_server_hello(0x001D, version=0x0303))
    done = b"\x16\x03\x03\x00\x04\x0e\x00\x00\x00"
    answer = tls_probe.read_server_flight(bytes(hello) + done)
    assert answer["tls_version"] == "TLSv1.2" and answer["group"] is None and answer["group_id"] is None


def _server_key_exchange(body):
    message = bytes([tls_probe._SERVER_KEY_EXCHANGE]) + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message


@pytest.mark.parametrize("body", [
    # Finite-field Diffie-Hellman: the two-byte length of the prime p comes first, then p, g and the server's value.
    (256).to_bytes(2, "big") + b"\xe7" * 256 + b"\x00\x01\x02" + (256).to_bytes(2, "big") + b"\x5a" * 256,
    # ECDHE over a curve given by its parameters rather than its name: curve_type 1 (explicit prime) and 2
    # (explicit characteristic-2), each followed by bytes a named group's code point would sit in.
    b"\x01\x00\x17" + b"\x20" + b"\x11" * 32,
    b"\x02\x00\x1d" + b"\x11" * 16,
], ids=["ffdhe", "explicit-prime", "explicit-char2"])
def test_a_tls12_key_exchange_with_explicit_parameters_names_no_group(body):
    hello = _server_hello(0x001D, version=0x0303)
    answer = tls_probe.read_server_flight(hello + _server_key_exchange(body))
    assert answer["tls_version"] == "TLSv1.2" and answer["group"] is None and answer["group_id"] is None, answer
    assert answer["hybrid"] is False
    # The control: curve_type 3 (named_curve) is followed by the group it names.
    named = tls_probe.read_server_flight(hello + _server_key_exchange(b"\x03\x00\x18" + b"\x41" + b"\x04" * 65))
    assert (named["group"], named["group_id"]) == ("secp384r1", 0x0018), named


# --- live, on this machine's loopback --------------------------------------------------------------------

def _context(curve=None):
    import _mail_tls_server as certs
    cert, key = certs.server_certificate(["localhost", "127.0.0.1"])
    folder = tempfile.mkdtemp()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certs.write_chain(folder, key, cert))
    if curve:
        context.set_ecdh_curve(curve)
    return context


class _Server:
    """Accepts connections on 127.0.0.1 until closed and completes no more than a handshake with each."""

    def __init__(self, context=None, reply=None):
        self.context, self.reply = context, reply
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(10)
                try:
                    if self.reply is not None:
                        conn.recv(4096)
                        conn.sendall(self.reply)
                    else:
                        with self.context.wrap_socket(conn, server_side=True):
                            pass
                except (OSError, ssl.SSLError):
                    pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.sock.close()
        self.thread.join(5)


@pytest.mark.parametrize("curve, group", [("prime256v1", "secp256r1"), ("secp384r1", "secp384r1")])
def test_the_probe_reads_the_group_a_live_server_chose(curve, group):
    # The server allows one group, which the default client supports without sending a key share for it
    # first: the server asks again (a HelloRetryRequest), and the probe has to answer it to see the hello.
    with _Server(_context(curve)) as server:
        answer = tls_probe.probe("127.0.0.1", server.port, timeout=10)
    assert answer["answer"] == "tls" and answer["tls_version"] == "TLSv1.3"
    assert answer["group"] == group and answer["hello_retry"] == group, answer


def test_the_program_reports_a_server_in_plain_http_as_not_serving_tls():
    with _Server(reply=b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n") as server:
        ran = subprocess.run([sys.executable, "-B", "-m", "app.core.tls_probe", "--port", str(server.port)],
                             cwd=ROOT, capture_output=True, text=True, timeout=60)
    report = json.loads(ran.stdout.strip().splitlines()[-1])
    assert ran.returncode == 0 and report["ok"] is True
    assert report["serves_tls"] is False and report["answer"] == "http"
    assert report["client_openssl"] == ssl.OPENSSL_VERSION


def test_the_program_reports_a_tls_server_and_its_group():
    with _Server(_context("secp384r1")) as server:
        ran = subprocess.run([sys.executable, "-B", "-m", "app.core.tls_probe", "--port", str(server.port)],
                             cwd=ROOT, capture_output=True, text=True, timeout=60)
    report = json.loads(ran.stdout.strip().splitlines()[-1])
    assert ran.returncode == 0 and report["ok"] is True and report["serves_tls"] is True
    assert report["group"] == "secp384r1" and report["hybrid"] is False


def test_the_program_counts_a_server_that_ends_the_handshake_with_an_alert_as_serving_tls():
    # A fatal handshake_failure alert (40), as a TLS server sends when it has no group in common with the client:
    # the port speaks TLS, though no key exchange was agreed.
    with _Server(reply=b"\x15\x03\x03\x00\x02\x02\x28") as server:
        ran = subprocess.run([sys.executable, "-B", "-m", "app.core.tls_probe", "--port", str(server.port)],
                             cwd=ROOT, capture_output=True, text=True, timeout=60)
    report = json.loads(ran.stdout.strip().splitlines()[-1])
    assert ran.returncode == 0 and report["ok"] is True
    assert report["answer"] == "alert" and report["alert"] == 40 and report["serves_tls"] is True, report


def test_the_program_says_when_nothing_listens():
    with socket.create_server(("127.0.0.1", 0)) as sock:
        port = sock.getsockname()[1]
    ran = subprocess.run([sys.executable, "-B", "-m", "app.core.tls_probe", "--port", str(port), "--timeout", "5"],
                         cwd=ROOT, capture_output=True, text=True, timeout=60)
    report = json.loads(ran.stdout.strip().splitlines()[-1])
    assert ran.returncode == 1 and report["ok"] is False and str(port) in report["error"]
