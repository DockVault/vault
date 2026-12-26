"""Post-quantum HTTPS: the vault's own HTTPS agrees X25519MLKEM768 with a client that offers nothing else, and the
check `dockvault.py status` runs says whether a browser gets it.

Where the vault serves HTTPS itself (API_USE_HTTPS), uvicorn builds the TLS context from the vault's options
(app.api.api_server.uvicorn_options): the certificate and the key, nothing else, so OpenSSL's own defaults choose the
key exchange groups, and OpenSSL 3.5 and later offer the hybrid X25519MLKEM768 (ML-KEM-768 with X25519, 0x11EC).
The check below starts that server as the vault does (uvicorn.Config with uvicorn_options, API_USE_HTTPS=true and a
fresh self-signed RSA certificate like the one setup makes), with a small app in place of the vault's (the handshake
is uvicorn's, below any app), and connects to it with:

- a client that offers X25519MLKEM768 and no other group (its OpenSSL told so by an OPENSSL_CONF file of its own,
  the only way Python 3.14 has to choose groups), on TLS 1.3: it must connect and get an HTTP answer, and the
  server's ServerHello, read from the bytes on the wire, must name that group;
- a client with OpenSSL's default groups: it gets X25519MLKEM768 too, as a current browser does;
- app.core.tls_probe, the check `dockvault.py status` runs inside the web container (a default client on the
  image's OpenSSL): it must report that group, and the status line must call it post-quantum.

The negative control is the same server with its context limited to one classical group (set_ecdh_curve, which
replaces the whole group list): the X25519MLKEM768 client must fail, while the default client still connects, with
that classical group, so the refusal is the group's, and the status check must report that classical group. So the
check can see the difference. A third server is the same setup whose OpenSSL configuration ranks X25519 above
X25519MLKEM768: it agrees the hybrid with the client that offers nothing else, gives the default client X25519, and
the status check, whose client asks as browsers ask, must not call it post-quantum. Each server runs in a process of
its own, so that an OPENSSL_CONF given to it reaches nothing else.

It runs where OpenSSL can do it: inside the image of the running stack (docker exec, as tests/test_image_trust_store.py
does; the stack lane of the test workflow), whose Python links Alpine's OpenSSL 3.5 or later; and in this Python,
when its OpenSSL is 3.5 or later and uvicorn is installed (it skips otherwise, saying why). The rest of the module
holds what the README and the hardening guide say about the check to what it prints.
"""
import importlib.util
import json
import os
import ssl
import struct
import subprocess
import sys
import tempfile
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
# are read, as in a deployment that serves HTTPS itself; CLIENT and SERVER are put in front of it. It runs from the
# vault's code (this checkout, or /app in the image), so app.core.tls_probe is the one status runs.
_CHECK = r'''
import datetime, json, os, shutil, ssl, subprocess, sys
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
    # The check `dockvault.py status` runs in the web container, with this process's default client.
    from app.core import tls_probe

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
            # Its own line is the JSON one: the vault may print start-up lines of its own first (a personal deployment
            # names its profile).
            line = next((line for line in server.stdout if line.startswith("{")), "")
            if not line:
                server.wait(30)
                log.seek(0)
                raise SystemExit("the %s server did not start: %s" % (label, log.read()[-1500:]))
            started = json.loads(line)
            port = started["port"]
            return {"tls_options": started["tls_options"],
                    "hybrid_only": client(port, only_the_hybrid),
                    "default": client(port, None),
                    "probe": tls_probe.probe("127.0.0.1", port, timeout=20)}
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
    return "CLIENT = %r\nSERVER = %r\n" % (_CLIENT, _SERVER) + _CHECK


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


def test_the_status_checks_probe_reports_the_group_each_server_chose(handshakes):
    # app.core.tls_probe's default client offers X25519MLKEM768 first, with classical groups too, as browsers do.
    agreed = handshakes["vault_server"]["probe"]
    assert agreed["answer"] == "tls" and agreed["tls_version"] == "TLSv1.3", agreed
    assert agreed["group_id"] == HYBRID and agreed["group"] == "X25519MLKEM768" and agreed["hybrid"] is True, agreed
    # The server limited to secp384r1 asks for that group (a HelloRetryRequest), and the probe reads the group of the
    # ServerHello after it.
    limited = handshakes["classical_server"]["probe"]
    assert limited["answer"] == "tls" and limited["group_id"] == SECP384R1, limited
    assert limited["hybrid"] is False and limited["hello_retry"] == "secp384r1", limited


def test_the_probe_sees_a_server_that_gives_browsers_a_classical_group(handshakes):
    # The vault's setup with an OpenSSL configuration that ranks X25519 above X25519MLKEM768: a client that offers
    # only the hybrid still gets it, while a client with OpenSSL's default groups (as a browser, the hybrid first,
    # with key shares for it and X25519) gets X25519. The status check must not call that server post-quantum.
    server = handshakes["classical_first_server"]
    alone = server["hybrid_only"]
    assert alone["connected"], alone.get("error")
    assert _chosen_group(alone["received"]) == HYBRID
    default = server["default"]
    assert _offered(default["sent"])[0][0] == HYBRID and default["connected"], default.get("error")
    assert _chosen_group(default["received"]) == X25519
    probe = server["probe"]
    assert probe["answer"] == "tls" and probe["group_id"] == X25519 and probe["hybrid"] is False, probe


def test_the_status_line_is_green_only_for_the_server_that_gives_browsers_the_hybrid(handshakes):
    def line(name):
        answer = dict(handshakes[name]["probe"], ok=True, serves_tls=True, client_openssl=handshakes["openssl"])
        return dv.describe_web_tls(answer)

    agreed = line("vault_server")
    assert [colour for _text, colour in agreed] == ["green"], agreed
    assert agreed[0][0].startswith("HTTPS key exchange: the vault serves HTTPS itself, and a default client "
                                   "negotiates X25519MLKEM768 over TLSv1.3: a post-quantum hybrid"), agreed
    for name, group in (("classical_server", "secp384r1"), ("classical_first_server", "x25519")):
        said = line(name)
        assert said[0][1] == "yellow" and "negotiates %s over TLSv1.3: a classical key exchange" % group in said[0][0]
        assert "green" not in [colour for _text, colour in said], said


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


def _readme_section():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    _, found, rest = readme.partition("\n### Post-quantum key exchange\n")
    assert found, "the README has no section 'Post-quantum key exchange'"
    return _flat(rest.split("\n## ", 1)[0].split("\n### ", 1)[0])


def test_the_readme_says_it_once_in_transport_and_links_its_one_section():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    readme = _flat(text)
    said = ("Where the vault serves HTTPS itself, it agrees each connection's keys with the hybrid post-quantum "
            "exchange `X25519MLKEM768` whenever the browser offers it; behind a reverse proxy, the proxy decides "
            "(see [Post-quantum key exchange](#post-quantum-key-exchange) below, and `python dockvault.py status`).")
    assert readme.count(said) == 1
    transport = _flat(text.split("- **Transport:**", 1)[1].split("\n- **", 1)[0])
    assert transport.count("X25519MLKEM768") == 1, transport
    headings = [line for line in text.splitlines() if line.startswith("#") and "quantum" in line.lower()]
    assert headings == ["### Post-quantum key exchange"], headings
    assert _github_anchor(headings[0][4:]) == "post-quantum-key-exchange"
    # The section sends a proxy's operator to the guide's one section on it.
    assert "[hardening guide](docs/guides/hardening.md#post-quantum-https)" in _readme_section()
    guide = (ROOT / "docs" / "guides" / "hardening.md").read_text(encoding="utf-8")
    anchors = [_github_anchor(line[3:]) for line in guide.splitlines() if line.startswith("## ")]
    assert anchors.count("post-quantum-https") == 1, anchors
    assert len([line for line in guide.splitlines() if line.startswith("#") and "quantum" in line.lower()]) == 1


def test_the_guides_checklist_points_to_its_own_section():
    guide = _flat((ROOT / "docs" / "guides" / "hardening.md").read_text(encoding="utf-8"))
    assert ("`python dockvault.py status` says which applies, and [Post-quantum HTTPS](#post-quantum-https) below "
            "says how to check a proxy.") in guide


def test_the_guide_says_what_the_vault_does_what_a_proxy_must_offer_and_how_to_check():
    section = _guide_section()
    for opening in ("**What the vault does itself.**", "**Behind a reverse proxy, the proxy decides.**",
                    "**How to check.**"):
        assert opening in section, opening
    assert "the proxy must offer `X25519MLKEM768` itself" in section
    assert "openssl s_client -connect vault.example.com:443 -groups X25519MLKEM768 </dev/null" in section
    # The status line says the same of a proxy.
    said = " ".join(text for text, _colour in dv.describe_web_tls(
        {"ok": True, "answer": "tls", "serves_tls": True, "group": "X25519MLKEM768", "tls_version": "TLSv1.3",
         "hybrid": True, "client_openssl": "OpenSSL 3.5.10", "trusted_proxies": True}))
    assert "browsers that reach the vault through that proxy negotiate with the proxy, and the proxy decides" in said


def test_the_guide_and_the_readme_describe_the_line_status_prints():
    section, readme = _guide_section(), _readme_section()
    assert "`python dockvault.py status` asks the running web container and prints an `HTTPS key exchange:` line" \
        in section
    assert "prints it on its `HTTPS key exchange:` line" in readme
    for text in (section, readme):
        assert "so this host's OpenSSL plays no part" in text
    hybrid = {"ok": True, "answer": "tls", "serves_tls": True, "group": "X25519MLKEM768", "tls_version": "TLSv1.3",
              "hybrid": True, "client_openssl": "OpenSSL 3.5.10"}
    plain = {"ok": True, "answer": "http", "serves_tls": False}
    answers = (None, {"ok": False, "error": "refused"}, plain, {"ok": True, "answer": "closed"}, hybrid,
               dict(hybrid, group="x25519", hybrid=False), dict(hybrid, group="x25519", hybrid=False,
                                                                 client_openssl="OpenSSL 3.3.2"))
    for answer in answers:
        assert dv.describe_web_tls(answer)[0][0].startswith("HTTPS key exchange: "), answer
    # Green only when the vault chooses a hybrid group, and any of the probe's hybrid groups counts, not only the
    # default one; otherwise the classical group and what can cause it.
    assert "The line is green only when that group is a post-quantum hybrid group, `X25519MLKEM768` by default" \
        in section
    assert "green when the vault chooses a post-quantum hybrid group, X25519MLKEM768 by default" in readme
    assert [dv.describe_web_tls(a)[0][1] == "green" for a in answers] == [False] * 4 + [True, False, False]
    from app.core import tls_probe
    hybrids = sorted(tls_probe.GROUP_NAMES[g] for g in tls_probe.HYBRID_GROUPS)
    assert "SecP384r1MLKEM1024" in hybrids and "X25519MLKEM768" in hybrids, hybrids
    for name in hybrids:
        assert dv.describe_web_tls(dict(hybrid, group=name))[0][1] == "green", name
    for text in (section, readme):
        assert "green only when that group is `X25519MLKEM768`" not in text
        assert "green when the vault chooses X25519MLKEM768," not in text
    assert "an image whose OpenSSL is older than 3.5, or something given to the deployment that narrows the groups" \
        in section
    classical = " ".join(t for t, _c in dv.describe_web_tls(dict(hybrid, group="x25519", hybrid=False)))
    assert "narrows the groups, such as an OpenSSL configuration file" in classical
    old = " ".join(t for t, _c in dv.describe_web_tls(dict(hybrid, group="x25519", hybrid=False,
                                                           client_openssl="OpenSSL 3.3.2")))
    assert "older than 3.5" in old
    # Where the vault serves plain HTTP, the line says so, and that the proxy decides.
    assert "where the vault serves plain HTTP behind a proxy, the line says so, and that the proxy decides" in section
    said = dv.describe_web_tls(plain)[0][0]
    assert "serves plain HTTP" in said and "proxy decides the key exchange" in said
