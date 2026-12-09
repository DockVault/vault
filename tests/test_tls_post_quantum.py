"""Post-quantum HTTPS: the vault's own HTTPS agrees X25519MLKEM768 with a client that offers nothing else, and the
host tool's status says whether it does.

Where the vault serves HTTPS itself (API_USE_HTTPS), uvicorn builds the TLS context from the vault's options
(app.api.api_server.uvicorn_options): the certificate and the key, nothing else, so OpenSSL's own defaults choose the
key exchange groups, and OpenSSL 3.5 and later offer the hybrid X25519MLKEM768 (ML-KEM-768 with X25519, 0x11EC).
The check below starts that server as the vault does (uvicorn.Config with uvicorn_options, API_USE_HTTPS=true and a
fresh self-signed RSA certificate like the one setup makes), with a small app in place of the vault's (the handshake
is uvicorn's, below any app), and connects to it with:

- a client that offers X25519MLKEM768 and no other group (its OpenSSL told so by an OPENSSL_CONF file of its own,
  the only way Python 3.14 has to choose groups), on TLS 1.3: it must connect and get an HTTP answer, and the
  server's ServerHello, read from the bytes on the wire, must name that group;
- the host tool's own probe (dockvault.py, tls_hybrid_probe): it must report that group;
- a client with OpenSSL's default groups: it gets X25519MLKEM768 too, as a current browser does.

The negative control is the same server with its context limited to one classical group (set_ecdh_curve, which
replaces the whole group list): the X25519MLKEM768 client must fail and the probe must report a refusal (asked
again with classical groups, the server chooses that one), while the default client still connects, with that classical
group, so the refusal is the group's. So the check can see the difference. A third server is the same setup whose
OpenSSL configuration ranks X25519 above X25519MLKEM768: it agrees the hybrid with the client that offers nothing
else, gives the default client X25519, and the probe, which asks again as browsers ask, must not call it post-quantum.
Each server runs in a process of its own, so that an OPENSSL_CONF given to it reaches nothing else.

It runs where OpenSSL can do it: inside the image of the running stack (docker exec, as tests/test_image_trust_store.py
does; the stack lane of the test workflow), whose Python links Alpine's OpenSSL 3.5 or later; and in this Python,
when its OpenSSL is 3.5 or later and uvicorn is installed (it skips otherwise, saying why). The rest of the module
checks the probe and the status line offline, on answers captured from the image's OpenSSL and on stubbed ones.
"""
import importlib.util
import json
import os
import ssl
import struct
import subprocess
import sys
import tempfile
import types
import uuid
from pathlib import Path

import pytest

from conftest import skip_if_container_absent

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("dockvault_tls", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

HYBRID = 0x11EC
X25519 = 0x001D
SECP384R1 = 0x0018
ANSWERS = json.loads((Path(__file__).resolve().parent / "fixtures" / "tls" / "handshake-answers.json")
                     .read_text(encoding="utf-8"))


def _captured(name):
    """The bytes of a captured answer (the fixture keeps them as hex, in short strings)."""
    return bytes.fromhex("".join(ANSWERS["answers"][name]["bytes"]))

# A client in a process of its own, so that an OPENSSL_CONF given to it changes its groups and nothing else. It
# keeps the first bytes it sent and received, from which the test reads the groups it offered and the one the
# server chose (Python 3.14 cannot say which group a connection agreed; 3.15 can, and then says it too).
_CLIENT = r'''
import json, socket, ssl, sys
port, tls13_only = int(sys.argv[1]), sys.argv[2] == "tls13"
context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
if tls13_only:
    context.minimum_version = ssl.TLSVersion.TLSv1_3
incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
tls = context.wrap_bio(incoming, outgoing, server_hostname="localhost")
sent, received = bytearray(), bytearray()
result = {"connected": False}
sock = socket.create_connection(("127.0.0.1", port), timeout=30)

def flush():
    data = outgoing.read()
    if data:
        sent.extend(data)
        sock.sendall(data)

def pull():
    data = sock.recv(65536)
    received.extend(data)
    if data:
        incoming.write(data)
    else:
        incoming.write_eof()
    return bool(data)

try:
    while True:
        try:
            tls.do_handshake()
            break
        except ssl.SSLWantReadError:
            flush()
            if not pull():
                raise ConnectionError("the server closed the connection during the handshake")
    flush()
    tls.write(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    flush()
    response = b""
    while True:
        try:
            chunk = tls.read(65536)
        except ssl.SSLWantReadError:
            if not pull():
                break
            continue
        except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
            break
        if not chunk:
            break
        response += chunk
    result = {"connected": True, "version": tls.version(), "response": response.decode("latin-1")[:200]}
    group = getattr(tls, "group", None)
    if group is not None:
        result["group"] = group()
except Exception as exc:
    try:
        flush()
    except OSError:
        pass
    result["error"] = "%s: %s" % (type(exc).__name__, exc)
finally:
    sock.close()
result["sent"] = bytes(sent[:8192]).hex()
result["received"] = bytes(received[:8192]).hex()
print(json.dumps(result))
'''

# The vault's HTTPS setup around a small app, in a process of its own, so that an OPENSSL_CONF given to it changes the
# server's groups and nothing else; an argument limits its context to that one group (set_ecdh_curve). It prints the
# port it listens on and the TLS options the vault gave it, then serves until its input is closed.
_SERVER = r'''
import json, sys, threading, time
import uvicorn
from app.api import api_server


async def small_app(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    elif scope["type"] == "http":
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"served"})


options = api_server.uvicorn_options(host="127.0.0.1", port=0)
config = uvicorn.Config(small_app, **options)
config.load()
if config.ssl is None:
    raise SystemExit("the vault's server options carry no TLS: " + ", ".join(sorted(options)))
if len(sys.argv) > 1:
    config.ssl.set_ecdh_curve(sys.argv[1])
server = uvicorn.Server(config)
thread = threading.Thread(target=server.run, daemon=True)
thread.start()
deadline = time.monotonic() + 60
while not server.started:
    if not thread.is_alive() or time.monotonic() > deadline:
        raise SystemExit("the server did not start")
    time.sleep(0.05)
print(json.dumps({"port": server.servers[0].sockets[0].getsockname()[1],
                  "tls_options": sorted(name for name in options if name.startswith("ssl"))}), flush=True)
sys.stdin.read()
server.should_exit = True
thread.join(30)
'''

# The check. API_USE_HTTPS, API_SSL_CERTFILE and API_SSL_KEYFILE are in its environment before the vault's settings
# are read, as in a deployment that serves HTTPS itself; DOCKVAULT_SOURCE, CLIENT and SERVER are put in front of it.
_CHECK = r'''
import datetime, importlib.util, json, os, shutil, ssl, subprocess, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

work = os.path.dirname(os.environ["API_SSL_CERTFILE"])
os.makedirs(work, exist_ok=True)
result = {"python": sys.version.split()[0], "openssl": ssl.OPENSSL_VERSION}
try:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(hours=1))
                   .not_valid_after(now + datetime.timedelta(hours=6))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
                   .sign(key, hashes.SHA256()))
    with open(os.environ["API_SSL_KEYFILE"], "wb") as handle:
        handle.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    with open(os.environ["API_SSL_CERTFILE"], "wb") as handle:
        handle.write(certificate.public_bytes(serialization.Encoding.PEM))

    def groups_file(file_name, groups):
        path = os.path.join(work, file_name)
        with open(path, "w") as handle:
            handle.write("openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_configuration\n"
                         "[ssl_configuration]\nsystem_default = groups\n[groups]\nGroups = %s\n" % groups)
        return path

    only_the_hybrid = groups_file("client-groups.cnf", "X25519MLKEM768")
    # A server whose own preference puts X25519 in a tier above X25519MLKEM768: it agrees the hybrid only with a
    # client that offers nothing else, and gives a browser X25519.
    classical_first = groups_file("server-groups.cnf", "X25519/X25519MLKEM768")
    tool = os.path.join(work, "dockvault.py")
    with open(tool, "w", encoding="utf-8") as handle:
        handle.write(DOCKVAULT_SOURCE)
    spec = importlib.util.spec_from_file_location("dockvault", tool)
    dockvault = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dockvault)

    def client(port, groups):
        env = dict(os.environ)
        if groups:
            env["OPENSSL_CONF"] = groups
        ran = subprocess.run([sys.executable, "-c", CLIENT, str(port), "tls13" if groups else "any"], env=env,
                             capture_output=True, text=True, timeout=120)
        if ran.returncode != 0:
            return {"connected": False, "error": (ran.stderr or ran.stdout)[-1500:]}
        return json.loads(ran.stdout.strip().splitlines()[-1])

    def serve_and_connect(label, classical_group=None, server_groups=None):
        env = dict(os.environ)
        if server_groups:
            env["OPENSSL_CONF"] = server_groups
        log = open(os.path.join(work, label + ".log"), "w+")
        server = subprocess.Popen([sys.executable, "-c", SERVER] + ([classical_group] if classical_group else []),
                                  env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True)
        try:
            line = server.stdout.readline()
            if not line:
                server.wait(30)
                log.seek(0)
                raise SystemExit("the %s server did not start: %s" % (label, log.read()[-1500:]))
            started = json.loads(line)
            port = started["port"]
            return {"tls_options": started["tls_options"],
                    "hybrid_only": client(port, only_the_hybrid),
                    "default": client(port, None),
                    "probe": dockvault.tls_hybrid_probe("127.0.0.1", port, server_name="localhost", timeout=20)}
        finally:
            server.stdin.close()
            try:
                server.wait(30)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(30)
            log.close()

    result["vault_server"] = serve_and_connect("vault")
    result["classical_server"] = serve_and_connect("classical", classical_group="secp384r1")
    result["classical_first_server"] = serve_and_connect("classical-first", server_groups=classical_first)
finally:
    shutil.rmtree(work, ignore_errors=True)
print(json.dumps(result))
'''


def _script():
    source = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    return "DOCKVAULT_SOURCE = %r\nCLIENT = %r\nSERVER = %r\n" % (source, _CLIENT, _SERVER) + _CHECK


def _tls_env(work):
    return {"API_USE_HTTPS": "true", "API_SSL_CERTFILE": work + "/cert.pem", "API_SSL_KEYFILE": work + "/key.pem"}


def _last_json(ran):
    assert ran.returncode == 0, (ran.stderr or ran.stdout)[-3000:]
    return json.loads(ran.stdout.strip().splitlines()[-1])


def _run_here():
    """The check in this Python, when its OpenSSL can do ML-KEM and uvicorn is installed; a skip saying why not."""
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        pytest.skip("this Python's %s has no ML-KEM: X25519MLKEM768 needs OpenSSL 3.5 or later. The image's Python "
                    "has it: the stack lane runs this check inside the image." % ssl.OPENSSL_VERSION)
    if importlib.util.find_spec("uvicorn") is None:
        pytest.skip("uvicorn is not installed in this Python: the stack lane runs this check inside the image")
    work = Path(tempfile.mkdtemp(prefix="tls-check-")).as_posix()
    try:
        ran = subprocess.run([sys.executable, "-"], input=_script(), cwd=ROOT, env=dict(os.environ, **_tls_env(work)),
                             capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired as exc:
        pytest.fail(f"the check did not finish within {exc.timeout} s")
    return _last_json(ran)


def _run_in_the_image():
    """The check inside the running stack's web container, whose Python and OpenSSL are the image's."""
    container = os.environ.get("VAULT_API_CONTAINER", "vault-api")
    work = "/tmp/tls-check-" + uuid.uuid4().hex
    command = ["docker", "exec", "-i"]
    for name, value in _tls_env(work).items():
        command += ["-e", "%s=%s" % (name, value)]
    try:
        ran = subprocess.run(command + [container, "python", "-"], input=_script(), capture_output=True, text=True,
                             timeout=300)
    except FileNotFoundError as exc:
        pytest.skip(f"docker unavailable: {exc}")
    except subprocess.TimeoutExpired as exc:
        pytest.fail(f"the check did not finish within {exc.timeout} s")
    skip_if_container_absent(ran, container)
    return _last_json(ran)


@pytest.fixture(scope="module", params=["here", pytest.param("image", marks=pytest.mark.docker)])
def handshakes(request):
    """What the check found: in this Python, or inside the image (one run of each for the module)."""
    return _run_here() if request.param == "here" else _run_in_the_image()


# --- Reading the bytes on the wire (independent of the host tool's own reader) ---

def _handshake_message(data):
    """(type, body) of the first handshake message at the start of ``data``, a run of TLS records."""
    data = bytes.fromhex(data) if isinstance(data, str) else data
    payload = b""
    while len(payload) < 4 or len(payload) < 4 + int.from_bytes(payload[1:4], "big"):
        kind, _version, length = struct.unpack("!BHH", data[:5])
        assert kind == 22, "not a handshake record: %s" % data[:8].hex()
        payload += data[5:5 + length]
        data = data[5 + length:]
    return payload[0], payload[4:4 + int.from_bytes(payload[1:4], "big")]


def _hello_extensions(data, client):
    """The extensions of the ClientHello (``client``) or ServerHello at the start of ``data``, by type."""
    kind, body = _handshake_message(data)
    assert kind == (1 if client else 2), kind
    position = 35 + body[34]
    if client:
        position += 2 + int.from_bytes(body[position:position + 2], "big")
        position += 1 + body[position]
    else:
        position += 3
    end = position + 2 + int.from_bytes(body[position:position + 2], "big")
    position += 2
    found = {}
    while position < end:
        kind, size = struct.unpack("!HH", body[position:position + 4])
        found[kind] = body[position + 4:position + 4 + size]
        position += 4 + size
    return found


def _numbers(data):
    return [int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2)]


def _offered(client_hello):
    """(supported groups, groups with a key share and its size, versions) a ClientHello offers."""
    extensions = _hello_extensions(client_hello, client=True)
    groups = _numbers(extensions[0x000A][2:])
    shares, position, data = [], 2, extensions[0x0033]
    while position < len(data):
        group, size = struct.unpack("!HH", data[position:position + 4])
        shares.append((group, size))
        position += 4 + size
    return groups, shares, _numbers(extensions[0x002B][1:])


def _chosen_group(server_first_bytes):
    """The group of the key share in the server's first ServerHello (or HelloRetryRequest)."""
    return int.from_bytes(_hello_extensions(server_first_bytes, client=False)[0x0033][:2], "big")


# --- The handshakes ---

def test_a_client_offering_only_x25519mlkem768_connects_to_the_vaults_own_https_with_it(handshakes):
    client = handshakes["vault_server"]["hybrid_only"]
    groups, shares, versions = _offered(client["sent"])
    assert groups == [HYBRID] and shares == [(HYBRID, 1216)] and versions == [0x0304], (groups, shares, versions)
    assert client["connected"], client.get("error")
    assert client["version"] == "TLSv1.3", client
    assert client["response"].startswith("HTTP/1.1 200"), client["response"]
    assert _chosen_group(client["received"]) == HYBRID
    assert client.get("group", "X25519MLKEM768") == "X25519MLKEM768", client


def test_the_same_client_fails_where_the_server_is_limited_to_a_classical_group(handshakes):
    classical = handshakes["classical_server"]
    client = classical["hybrid_only"]
    assert _offered(client["sent"])[0] == [HYBRID]
    assert not client["connected"], "connected to a server limited to secp384r1 with X25519MLKEM768 alone"
    # The limited server still serves: a client that also offers classical groups is asked for secp384r1 and
    # connects with it. So the failure above is the group's, and the check tells the two servers apart.
    default = classical["default"]
    assert default["connected"], default.get("error")
    assert _chosen_group(default["received"]) == SECP384R1
    assert default["response"].startswith("HTTP/1.1 200"), default["response"]


def test_a_client_with_openssls_default_groups_gets_x25519mlkem768(handshakes):
    default = handshakes["vault_server"]["default"]
    assert HYBRID in _offered(default["sent"])[0]
    assert default["connected"], default.get("error")
    assert _chosen_group(default["received"]) == HYBRID


def test_the_host_tools_probe_reports_the_group_and_the_refusal(handshakes):
    assert handshakes["vault_server"]["probe"] == {"answer": "agreed", "group": HYBRID}
    # uvicorn's asyncio transport closes the connection without sending the alert, so the probe asked again with
    # classical groups and was asked for secp384r1.
    refused = handshakes["classical_server"]["probe"]
    assert refused["answer"] == "refused" and refused["classical"] == SECP384R1, refused


def test_the_probe_sees_a_server_that_gives_browsers_a_classical_group(handshakes):
    # The vault's setup with an OpenSSL configuration that ranks X25519 above X25519MLKEM768: a client that offers
    # only the hybrid still gets it, while a client with OpenSSL's default groups (as a browser, the hybrid first,
    # with key shares for it and X25519) gets X25519. The probe must not call that server post-quantum.
    server = handshakes["classical_first_server"]
    alone = server["hybrid_only"]
    assert alone["connected"], alone.get("error")
    assert _chosen_group(alone["received"]) == HYBRID
    default = server["default"]
    assert _offered(default["sent"])[0][0] == HYBRID and default["connected"], default.get("error")
    assert _chosen_group(default["received"]) == X25519
    assert server["probe"] == {"answer": "alone", "browser": X25519}


# --- The host tool's probe, offline ---

def _fixed_random(seed=7):
    state = {"n": seed}

    def random_bytes(count):
        out = bytearray()
        while len(out) < count:
            state["n"] = (state["n"] * 1103515245 + 12345) % 2 ** 31
            out += state["n"].to_bytes(4, "big")
        return bytes(out[:count])
    return random_bytes


def _encapsulation_key(client_hello):
    data = _hello_extensions(client_hello, client=True)[0x0033]
    return data[6:6 + 1184], data[6 + 1184:]


@pytest.mark.parametrize("server_name", [None, "vault.example.com"])
def test_the_probe_offers_x25519mlkem768_alone_on_tls13_with_a_key_share_a_server_takes(server_name):
    hello = dv.tls_hybrid_client_hello(server_name)
    assert hello[:3] == b"\x16\x03\x01"
    assert _offered(hello) == ([HYBRID], [(HYBRID, 1216)], [0x0304])
    extensions = _hello_extensions(hello, client=True)
    schemes = _numbers(extensions[0x000D][2:])
    # A server signs with its certificate's key: RSA (setup's self-signed one) needs RSA-PSS on TLS 1.3, and an ECDSA
    # certificate (many authorities issue one) needs its own scheme.
    assert {0x0804, 0x0805, 0x0806, 0x0403, 0x0503} <= set(schemes), schemes
    assert (0x0000 in extensions) == bool(server_name)
    if server_name:
        assert extensions[0x0000][5:] == server_name.encode()
    mlkem, x25519 = _encapsulation_key(hello)
    assert len(x25519) == 32
    # FIPS 203's check on an encapsulation key: every 12-bit coefficient below q = 3329.
    packed = mlkem[:1152]
    coefficients = []
    for i in range(0, len(packed), 3):
        coefficients += [packed[i] | (packed[i + 1] & 0x0F) << 8, packed[i + 1] >> 4 | packed[i + 2] << 4]
    assert len(coefficients) == 768 and max(coefficients) < 3329


def test_the_key_share_is_fresh_for_each_probe():
    first, second = dv.tls_hybrid_client_hello(), dv.tls_hybrid_client_hello()
    assert _encapsulation_key(first) != _encapsulation_key(second)
    assert dv.tls_hybrid_client_hello(random_bytes=_fixed_random()) == dv.tls_hybrid_client_hello(
        random_bytes=_fixed_random())


@pytest.mark.parametrize("hello, size, digest", [
    (lambda: dv.tls_hybrid_client_hello(random_bytes=_fixed_random()), 1363,
     "84d1bc8ade4ba4036fe32b253d09326f483f439b89ab2eb0ae72f58efebd92f9"),
    (lambda: dv.tls_hybrid_client_hello("vault.example.com", random_bytes=_fixed_random()), 1389,
     "ca2024b19d41e946fde0a94cd8a874dfa0b0075490cb071335172f2ce836c298"),
    (lambda: dv.tls_client_hello(dv.TLS_CLASSICAL_GROUPS, "vault.example.com", random_bytes=_fixed_random()), 209,
     "70ce60a1173de1b8dbc85d6dc4ec8c63b784180ed1caad1c004d0826e34e8272"),
])
def test_the_probes_hellos_keep_their_bytes(hello, size, digest):
    """The bytes of each hello from a fixed random source, frozen when the probe was checked against the image's
    OpenSSL: a change to how a hello is built shows here first, and calls for that check again."""
    import hashlib
    data = hello()
    assert (len(data), hashlib.sha256(data).hexdigest()) == (size, digest)


@pytest.mark.parametrize("name", sorted(ANSWERS["answers"]))
def test_the_probe_reads_what_the_images_openssl_answered(name):
    """Answers captured from the image's OpenSSL (the fixture's note says how)."""
    assert dv.tls_server_answer(_captured(name)) == ANSWERS["answers"][name]["reads_as"]


def test_the_captured_answers_are_what_their_names_say():
    assert _chosen_group(_captured("agreed_x25519mlkem768")) == HYBRID
    retry = _captured("retry_secp384r1")
    assert _chosen_group(retry) == SECP384R1 and _handshake_message(retry)[1][2:34] == dv.TLS_RETRY_REQUEST_RANDOM
    assert _chosen_group(_captured("browser_agreed_x25519mlkem768")) == HYBRID
    assert _chosen_group(_captured("browser_x25519_from_classical_first")) == X25519
    for name in ("agreed_x25519mlkem768", "browser_agreed_x25519mlkem768", "browser_x25519_from_classical_first"):
        assert _handshake_message(_captured(name))[1][2:34] != dv.TLS_RETRY_REQUEST_RANDOM, name
    # An alert record: fatal (2), handshake_failure (40).
    assert _captured("refused") == bytes.fromhex("15030300020228")


def _server_hello(extensions, random=b"\x11" * 32):
    body = b"\x03\x03" + random + b"\x00" + b"\x13\x02" + b"\x00"
    body += struct.pack("!H", len(extensions)) + extensions
    return b"\x02" + struct.pack("!I", len(body))[1:] + body


def _record(kind, fragment):
    return bytes([kind]) + b"\x03\x03" + struct.pack("!H", len(fragment)) + fragment


def test_the_probe_reads_a_server_hello_split_over_records_and_waits_for_all_of_it():
    message = _captured("agreed_x25519mlkem768")[5:]
    split = _record(22, message[:100]) + _record(22, message[100:])
    for cut in (0, 3, 5, 104, len(split) - 1):
        assert dv.tls_server_answer(split[:cut]) is None
    assert dv.tls_server_answer(split) == {"answer": "agreed", "group": HYBRID}


def test_the_probe_tells_an_older_protocol_and_a_server_that_is_not_https():
    # A ServerHello with no supported_versions extension: TLS 1.2 or older.
    tls12 = _server_hello(struct.pack("!HH", 0xFF01, 1) + b"\x00")
    assert dv.tls_server_answer(_record(22, tls12)) == {"answer": "older"}
    assert dv.tls_server_answer(b"HTTP/1.1 400 Bad Request\r\n\r\n") == {"answer": "not-tls"}
    assert dv.tls_server_answer(_record(22, b"\x0b\x00\x00\x00")) == {"answer": "not-tls"}
    assert dv.tls_server_answer(_record(21, b"\x02\x46")) == {"answer": "alert", "alert": 70}


def test_a_handshake_message_that_is_not_a_server_hello_never_reads_as_one():
    # The captured ServerHello that agreed X25519MLKEM768, with only its message type changed: read as a ServerHello,
    # its body would say "agreed".
    agreed = _captured("agreed_x25519mlkem768")
    assert agreed[5] == 2
    for kind in (1, 4, 8, 11, 13, 20):
        assert dv.tls_server_answer(agreed[:5] + bytes([kind]) + agreed[6:]) == {"answer": "not-tls"}, kind


def test_a_tls13_server_hello_without_a_key_share_is_not_an_agreement():
    no_share = _server_hello(struct.pack("!HHH", 0x002B, 2, 0x0304))
    assert dv.tls_server_answer(_record(22, no_share)) == {"answer": "not-tls"}
    # The same ServerHello with the key share it lacked agrees.
    with_share = _server_hello(struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack("!HHHH", 0x0033, 36, 0x001D, 32)
                               + b"\x09" * 32)
    assert dv.tls_server_answer(_record(22, with_share)) == {"answer": "agreed", "group": 0x001D}


def test_a_record_longer_than_tls_allows_is_not_tls_at_once():
    # TLS records carry at most 2^14 + 2048 bytes: a header that says more is not TLS, and the probe does not wait
    # for the rest of it.
    assert dv.tls_server_answer(b"\x16\x03\x03" + struct.pack("!H", 18433)) == {"answer": "not-tls"}
    assert dv.tls_server_answer(b"\x15\x03\x03" + struct.pack("!H", 65535)) == {"answer": "not-tls"}
    assert dv.tls_server_answer(b"\x16\x03\x03" + struct.pack("!H", 18432)) is None


def test_the_classical_client_hello_offers_three_classical_groups_with_an_x25519_share():
    hello = dv.tls_client_hello(dv.TLS_CLASSICAL_GROUPS, "vault.example.com")
    assert _offered(hello) == ([0x001D, 0x0017, SECP384R1], [(0x001D, 32)], [0x0304])
    with pytest.raises(ValueError):
        dv.tls_client_hello((SECP384R1,))


class _Connection:
    """A stand-in for a socket: hands out ``answer`` in pieces, keeps what is sent."""

    def __init__(self, answer, pieces=7):
        self.sent, self.closed, self.timeouts = b"", False, []
        size = max(1, len(answer) // pieces)
        self._pieces = [answer[i:i + size] for i in range(0, len(answer), size)]

    def sendall(self, data):
        self.sent += data

    def settimeout(self, value):
        self.timeouts.append(value)

    def recv(self, _size):
        return self._pieces.pop(0) if self._pieces else b""

    def close(self):
        self.closed = True


def _probe(*answers, **kwargs):
    """What the probe says when each connection it opens is answered in turn with ``answers``, the connections, and
    where it connected."""
    connections = [_Connection(answer) for answer in answers]
    asked = []

    def connect(address, timeout):
        asked.append((address, timeout))
        return connections[len(asked) - 1]
    result = dv.tls_hybrid_probe("127.0.0.1", 8443, server_name="vault.example.com", connect=connect, **kwargs)
    return result, connections[:len(asked)], asked


def test_the_probe_sends_its_client_hello_and_reads_the_answer_in_pieces():
    result, connections, asked = _probe(_captured("agreed_x25519mlkem768"), _captured("browser_agreed_x25519mlkem768"))
    assert result == {"answer": "agreed", "group": HYBRID}
    assert asked == [(("127.0.0.1", 8443), 5.0)] * 2
    alone, browser = connections
    assert _offered(alone.sent)[0] == [HYBRID]
    assert _offered(browser.sent)[0] == list(dv.TLS_BROWSER_GROUPS)
    for connection in connections:
        assert _hello_extensions(connection.sent, client=True)[0x0000][5:] == b"vault.example.com"
        assert connection.closed and all(0 < value <= 5.0 for value in connection.timeouts)


def test_the_browser_like_hello_offers_the_hybrid_first_with_key_shares_for_it_and_x25519():
    hello = dv.tls_browser_client_hello("vault.example.com")
    assert _offered(hello) == ([HYBRID, X25519, 0x0017, SECP384R1], [(HYBRID, 1216), (X25519, 32)], [0x0304])
    data = _hello_extensions(hello, client=True)[0x0033]
    assert data[6 + 1216:6 + 1216 + 4] == struct.pack("!HH", X25519, 32)
    assert dv.tls_browser_client_hello(random_bytes=_fixed_random()) == dv.tls_browser_client_hello(
        random_bytes=_fixed_random())
    assert dv.tls_browser_client_hello() != dv.tls_browser_client_hello()


_AGREED_X25519 = _record(22, _server_hello(struct.pack("!HHH", 0x002B, 2, 0x0304)
                                           + struct.pack("!HHHH", 0x0033, 36, X25519, 32) + b"\x09" * 32))
_RETRY_HYBRID = _record(22, _server_hello(struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack("!HHH", 0x0033, 2,
                                                                                                 HYBRID),
                                          random=dv.TLS_RETRY_REQUEST_RANDOM))


@pytest.mark.parametrize("browser, result", [
    # Captured from the image's OpenSSL: the vault's setup gives a browser the hybrid; a setup that ranks X25519 above
    # it gives a browser X25519.
    (_captured("browser_agreed_x25519mlkem768"), {"answer": "agreed", "group": HYBRID}),
    (_captured("browser_x25519_from_classical_first"), {"answer": "alone", "browser": X25519}),
    # A HelloRetryRequest for a classical group: a browser retries with it.
    (_captured("retry_secp384r1"), {"answer": "alone", "browser": SECP384R1}),
    # No ServerHello for the browser-like hello: what browsers get is not known, so it is no agreement.
    (_captured("refused"), {"answer": "browser-unanswered", "browser_answer": {"answer": "alert", "alert": 40}}),
    (b"", {"answer": "browser-unanswered", "browser_answer": {"answer": "closed"}}),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n", {"answer": "browser-unanswered", "browser_answer": {"answer": "not-tls"}}),
    # A HelloRetryRequest for the hybrid, whose key share the hello carried, is one a client must refuse.
    (_RETRY_HYBRID, {"answer": "browser-unanswered", "browser_answer": {"answer": "retry", "group": HYBRID}}),
])
def test_an_agreed_hybrid_is_asked_again_as_browsers_ask(browser, result):
    found, connections, _asked = _probe(_captured("agreed_x25519mlkem768"), browser)
    assert found == result
    assert [_offered(c.sent)[0] for c in connections] == [[HYBRID], list(dv.TLS_BROWSER_GROUPS)]


def test_a_refusal_is_told_from_a_server_that_answers_nobody_by_asking_again_with_classical_groups():
    agreed_x25519 = _AGREED_X25519
    # An alert, then a HelloRetryRequest asking for secp384r1 (both captured from the image's OpenSSL).
    result, connections, _asked = _probe(_captured("refused"), _captured("retry_secp384r1"))
    assert result == {"answer": "refused", "alert": 40, "classical": SECP384R1}
    assert [_offered(c.sent)[0] for c in connections] == [[HYBRID], list(dv.TLS_CLASSICAL_GROUPS)]
    assert all(c.closed for c in connections)
    # Closed without a word, as uvicorn's transport does, then a ServerHello with X25519.
    result, _connections, _asked = _probe(b"", agreed_x25519)
    assert result == {"answer": "refused", "alert": None, "classical": 0x001D}
    # Neither hello answered: nothing to tell.
    assert _probe(_captured("refused"), b"")[0] == {"answer": "no-tls13", "alert": 40}
    assert _probe(b"", b"HTTP/1.1 400 Bad Request\r\n\r\n")[0] == {"answer": "no-tls13", "alert": None}


def test_the_probe_asks_once_when_the_first_answer_says_enough():
    for answer, expected in ((b"HTTP/1.1 400 Bad Request\r\n\r\n", {"answer": "not-tls"}),
                             (_AGREED_X25519, {"answer": "agreed", "group": X25519}),
                             (_captured("retry_secp384r1"), {"answer": "retry", "group": SECP384R1})):
        result, connections, _asked = _probe(answer)
        assert result == expected and len(connections) == 1

    def refused(address, timeout):
        raise ConnectionRefusedError("connection refused")
    assert dv.tls_hybrid_probe("127.0.0.1", 443, connect=refused) == {"answer": "unreachable",
                                                                      "error": "connection refused"}


def test_the_probe_gives_up_on_an_answer_that_never_completes():
    result, connections, _asked = _probe(b"\x16\x03\x03\x40\x00" + b"\x02" * 64, timeout=0.0)
    assert result["answer"] == "unreachable" and "within" in result["error"], result
    assert connections[0].closed


def test_the_probe_reads_no_more_than_64_kib_of_an_answer():
    # A ServerHello that says it is 16 MiB long, sent in full records: it never completes, and the probe stops
    # reading after 64 KiB rather than reading on until the server stops sending.
    message = b"\x02\xff\xff\xff" + b"\x03\x03" + b"\x11" * 16378
    endless = b"".join(_record(22, message if i == 0 else b"\x00" * 16384) for i in range(12))
    connection = _Connection(endless, pieces=48)
    result = dv.tls_hybrid_probe("127.0.0.1", 443, connect=lambda address, timeout: connection)
    assert result == {"answer": "unreachable", "error": "no complete answer in its first 65536 bytes"}, result
    assert connection.closed and connection._pieces, "read the whole answer"
    assert len(endless) - sum(len(piece) for piece in connection._pieces) <= 65536 + len(endless) // 48


# --- What status says ---

PROXY = ("Behind a reverse proxy, browsers agree their keys with the proxy, not with the vault: the proxy decides, "
         "and it must offer X25519MLKEM768 itself.")


@pytest.mark.parametrize("answer, said, colour", [
    ({"answer": "agreed", "group": HYBRID},
     "X25519MLKEM768 (post-quantum hybrid) at 127.0.0.1:443, the vault's own HTTPS.", "green"),
    ({"answer": "alone", "browser": X25519},
     "127.0.0.1:443 agrees X25519MLKEM768 only with a client that offers nothing else: it chose X25519 for one that "
     "offers X25519MLKEM768 first and classical groups too, as browsers do, so browsers' connections are classical, "
     "not post-quantum.", "yellow"),
    ({"answer": "browser-unanswered", "browser_answer": {"answer": "alert", "alert": 40}},
     "could not check what browsers get: 127.0.0.1:443 agreed X25519MLKEM768 with a client that offers only that "
     "group, then gave no ServerHello to one that offers it first and classical groups too, as browsers do (TLS "
     "alert 40, handshake_failure).", "yellow"),
    ({"answer": "browser-unanswered", "browser_answer": {"answer": "closed"}},
     "could not check what browsers get: 127.0.0.1:443 agreed X25519MLKEM768 with a client that offers only that "
     "group, then gave no ServerHello to one that offers it first and classical groups too, as browsers do (it "
     "closed the connection).", "yellow"),
    ({"answer": "browser-unanswered", "browser_answer": {"answer": "retry", "group": HYBRID}},
     "could not check what browsers get: 127.0.0.1:443 agreed X25519MLKEM768 with a client that offers only that "
     "group, then gave no ServerHello to one that offers it first and classical groups too, as browsers do (a "
     "HelloRetryRequest for X25519MLKEM768).", "yellow"),
    ({"answer": "browser-unanswered", "browser_answer": {"answer": "unreachable", "error": "timed out"}},
     "could not check what browsers get: 127.0.0.1:443 agreed X25519MLKEM768 with a client that offers only that "
     "group, then gave no ServerHello to one that offers it first and classical groups too, as browsers do (timed "
     "out).", "yellow"),
    ({"answer": "refused", "alert": 40, "classical": SECP384R1},
     "127.0.0.1:443 refused (TLS alert 40, handshake_failure) a client that offers only X25519MLKEM768, and chose "
     "secp384r1 for one that offers classical groups: its connections are classical, not post-quantum.", "yellow"),
    ({"answer": "refused", "alert": 99, "classical": 0x001D},
     "127.0.0.1:443 refused (TLS alert 99) a client that offers only X25519MLKEM768, and chose X25519 for one that "
     "offers classical groups: its connections are classical, not post-quantum.", "yellow"),
    ({"answer": "refused", "alert": None, "classical": 0x001D},
     "127.0.0.1:443 closed the connection to a client that offers only X25519MLKEM768, and chose X25519 for one "
     "that offers classical groups: its connections are classical, not post-quantum.", "yellow"),
    ({"answer": "agreed", "group": 0x001D},
     "127.0.0.1:443 answered with X25519 when only X25519MLKEM768 was offered: its connections are not "
     "post-quantum.", "yellow"),
    ({"answer": "retry", "group": 0x0042},
     "127.0.0.1:443 answered with 0x0042 when only X25519MLKEM768 was offered: its connections are not "
     "post-quantum.", "yellow"),
    ({"answer": "older"},
     "127.0.0.1:443 answered with TLS 1.2 or older: not post-quantum, which needs TLS 1.3.", "yellow"),
    ({"answer": "not-tls"}, "could not check: 127.0.0.1:443 did not answer as an HTTPS server.", "yellow"),
    ({"answer": "no-tls13", "alert": None},
     "could not check: 127.0.0.1:443 answered neither a client that offers only X25519MLKEM768 nor one that offers "
     "classical groups (both on TLS 1.3).", "yellow"),
    ({"answer": "unreachable", "error": "connection refused"},
     "could not check: 127.0.0.1:443 did not answer (connection refused).", "grey"),
])
def test_the_status_line_says_what_the_probe_found_and_that_a_proxy_decides(answer, said, colour):
    assert dv.tls_hybrid_status_line("127.0.0.1", 443, answer) == (said + " " + PROXY, colour)


def test_the_words_for_an_answer_without_a_server_hello():
    assert dv._tls_answer_words({"answer": "not-tls"}) == "an answer that is not TLS"
    assert dv._tls_answer_words({"answer": "older"}) == "TLS 1.2 or older"
    assert dv._tls_answer_words({"answer": "alert", "alert": 99}) == "TLS alert 99"
    assert dv._tls_answer_words({}) == "no answer"


def test_an_ipv6_address_is_written_in_brackets():
    text, _colour = dv.tls_hybrid_status_line("::1", 8443, {"answer": "agreed", "group": HYBRID})
    assert text.startswith("X25519MLKEM768 (post-quantum hybrid) at [::1]:8443, ")


@pytest.mark.parametrize("env, target", [
    ({}, ("127.0.0.1", 443, None)),
    ({"WEB_HOST_PORT": "8443", "ALLOWED_HOSTS": "vault.example.com"}, ("127.0.0.1", 8443, "vault.example.com")),
    ({"WEB_BIND": "127.0.0.1", "ALLOWED_HOSTS": "https://Vault.Example.com:8443,other"},
     ("127.0.0.1", 443, "vault.example.com")),
    ({"WEB_BIND": "0.0.0.0", "ALLOWED_HOSTS": "10.0.0.5"}, ("127.0.0.1", 443, None)),
    ({"WEB_BIND": "192.0.2.10", "WEB_HOST_PORT": "70000"}, ("192.0.2.10", 443, None)),
    ({"WEB_BIND": "::", "ALLOWED_HOSTS": "https://[2001:db8::1]"}, ("::1", 443, None)),
    ({"WEB_BIND": "[::1]", "WEB_HOST_PORT": " 9443 "}, ("::1", 9443, None)),
    # A first address whose host is no DNS name the hello can carry: no server name, rather than a hello that cannot
    # be built (a name outside ASCII) or one a server may refuse.
    ({"ALLOWED_HOSTS": "https://bücher.example"}, ("127.0.0.1", 443, None)),
    ({"ALLOWED_HOSTS": "under_score.example"}, ("127.0.0.1", 443, None)),
    ({"ALLOWED_HOSTS": "a..b.example"}, ("127.0.0.1", 443, None)),
    ({"ALLOWED_HOSTS": "xn--bcher-kva.example,other"}, ("127.0.0.1", 443, "xn--bcher-kva.example")),
])
def test_status_asks_where_the_deployment_publishes_its_https(env, target):
    assert dv.tls_probe_target(env) == target
    assert dv.tls_hybrid_client_hello(target[2])[:3] == b"\x16\x03\x01"


def _status(monkeypatch, tmp_path, env, running=("vault",), answer=None):
    """The lines status prints about HTTPS, each with its colour, and the probes it made, while the containers named
    in ``running`` run."""
    printed, probes = [], []
    monkeypatch.setattr("builtins.print", lambda *a, **k: printed.append(" ".join(str(x) for x in a)))
    tool = dv.DockVault.__new__(dv.DockVault)
    tool.pal = types.SimpleNamespace(paint=lambda text, colour=None: "%s|%s" % (colour, text))
    tool.root = str(tmp_path)
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=combined\n", encoding="utf-8")
    monkeypatch.setattr(tool, "_load_env", lambda: dict(env))
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_passkey_addresses", lambda: None)
    monkeypatch.setattr(dv, "cert_self_issued", lambda path: False)
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    monkeypatch.setattr(dv, "container_running", lambda name, run=None: name in running)

    def probe(host, port, server_name=None, timeout=5.0, connect=None):
        probes.append((host, port, server_name))
        return answer
    monkeypatch.setattr(dv, "tls_hybrid_probe", probe)
    tool._print_status("combined")
    return [line.split("|", 1) for line in printed if "|" in line and "HTTPS key exchange" in line], probes


def test_status_says_what_the_running_deployments_https_agreed(monkeypatch, tmp_path):
    lines, probes = _status(monkeypatch, tmp_path, {"ALLOWED_HOSTS": "vault.example.com", "WEB_HOST_PORT": "8443"},
                            answer={"answer": "agreed", "group": HYBRID})
    assert probes == [("127.0.0.1", 8443, "vault.example.com")]
    assert lines == [["green", "  HTTPS key exchange: X25519MLKEM768 (post-quantum hybrid) at 127.0.0.1:8443, the "
                               "vault's own HTTPS. " + PROXY]]


def test_status_says_a_refusal(monkeypatch, tmp_path):
    lines, _probes = _status(monkeypatch, tmp_path, {"WEB_BIND": "127.0.0.1"},
                             answer={"answer": "refused", "alert": None, "classical": SECP384R1})
    assert lines == [["yellow", "  HTTPS key exchange: 127.0.0.1:443 closed the connection to a client that offers "
                                "only X25519MLKEM768, and chose secp384r1 for one that offers classical groups: its "
                                "connections are classical, not post-quantum. " + PROXY]]


def test_status_asks_nothing_of_a_deployment_that_is_not_running(monkeypatch, tmp_path):
    for running in ((), ("vault-db", "vault-redis"), ("vault-sftp",)):
        lines, probes = _status(monkeypatch, tmp_path, {}, running=running,
                                answer={"answer": "agreed", "group": HYBRID})
        assert lines == [] and probes == [], running


def test_status_asks_the_web_container_of_the_split_layout(monkeypatch, tmp_path):
    # COMPOSE_PROFILES=split runs the web server as vault-api and SFTP as vault-sftp, with no container named vault.
    lines, probes = _status(monkeypatch, tmp_path, {"ALLOWED_HOSTS": "vault.example.com"},
                            running=("vault-db", "vault-redis", "vault-api", "vault-sftp"),
                            answer={"answer": "agreed", "group": HYBRID})
    assert probes == [("127.0.0.1", 443, "vault.example.com")]
    assert lines == [["green", "  HTTPS key exchange: X25519MLKEM768 (post-quantum hybrid) at 127.0.0.1:443, the "
                               "vault's own HTTPS. " + PROXY]]


def test_status_leaves_out_a_server_name_the_hello_cannot_carry(monkeypatch, tmp_path):
    lines, probes = _status(monkeypatch, tmp_path, {"ALLOWED_HOSTS": "https://bücher.example"},
                            answer={"answer": "agreed", "group": HYBRID})
    assert probes == [("127.0.0.1", 443, None)] and len(lines) == 1


# --- What the docs say ---

def _flat(text):
    """The text with each run of white space made one space, so a line break never splits what is looked for."""
    return " ".join(text.split())


def _guide_section():
    guide = (ROOT / "docs" / "guides" / "hardening.md").read_text(encoding="utf-8")
    _, found, rest = guide.partition("\n## Post-quantum HTTPS\n")
    assert found, "the hardening guide has no section 'Post-quantum HTTPS'"
    return _flat(rest.split("\n## ", 1)[0])


def _github_anchor(heading):
    """The anchor GitHub gives a heading: lower case, punctuation other than hyphens dropped, spaces as hyphens."""
    return "".join(c for c in heading.strip().lower() if c.isalnum() or c in "- _").replace(" ", "-")


def test_the_readme_links_to_the_guides_section_on_post_quantum_https():
    readme = _flat((ROOT / "README.md").read_text(encoding="utf-8"))
    assert ("Where the vault serves HTTPS itself, it agrees each connection's keys with the hybrid post-quantum "
            "exchange `X25519MLKEM768` whenever the browser offers it; behind a reverse proxy, the proxy decides "
            "(see [Post-quantum HTTPS](docs/guides/hardening.md#post-quantum-https), and `python dockvault.py "
            "status`).") in readme
    guide = (ROOT / "docs" / "guides" / "hardening.md").read_text(encoding="utf-8")
    anchors = [_github_anchor(line[3:]) for line in guide.splitlines() if line.startswith("## ")]
    assert "post-quantum-https" in anchors, anchors


def test_the_guide_says_what_the_vault_does_what_a_proxy_must_offer_and_how_to_check():
    section = _guide_section()
    for opening in ("**What the vault does itself.**", "**Behind a reverse proxy, the proxy decides.**",
                    "**How to check.**"):
        assert opening in section, opening
    assert "the proxy must offer `X25519MLKEM768` itself" in section
    assert "openssl s_client -connect vault.example.com:443 -groups X25519MLKEM768 </dev/null" in section
    # The status line says the same of a proxy.
    assert "the proxy decides, and it must offer X25519MLKEM768 itself" in dv.TLS_PROXY_NOTE


def test_the_guide_describes_the_status_line_status_prints(monkeypatch, tmp_path):
    section = _guide_section()
    assert "`python dockvault.py status` asks the vault's own HTTPS port" in section
    assert "prints an `HTTPS key exchange:` line" in section
    lines, _probes = _status(monkeypatch, tmp_path, {}, answer={"answer": "agreed", "group": HYBRID})
    assert lines[0][1].startswith("  HTTPS key exchange: ")
    # Green only when both hellos agree the hybrid; the other answers the guide names are not green.
    assert "It is green only when both agree `X25519MLKEM768`" in section
    assert dv.tls_hybrid_status_line("127.0.0.1", 443, {"answer": "agreed", "group": HYBRID})[1] == "green"
    for answer in ({"answer": "refused", "alert": None, "classical": SECP384R1},
                   {"answer": "alone", "browser": X25519}):
        assert dv.tls_hybrid_status_line("127.0.0.1", 443, answer)[1] != "green", answer
    assert ("refused the hybrid and chose a classical group when asked again, or agreed the hybrid alone but gave "
            "browsers a classical group") in section
    # Where the vault serves plain HTTP, the line says it could not check.
    assert "where the vault serves plain HTTP behind a proxy, the line says it could not check" in section
    assert dv.tls_hybrid_status_line("127.0.0.1", 443, {"answer": "not-tls"})[0].startswith("could not check: ")
