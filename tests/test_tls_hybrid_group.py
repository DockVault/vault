"""In the image, a default TLS client negotiates the post-quantum hybrid X25519MLKEM768 with the vault's own HTTPS.

With API_USE_HTTPS=true the web server terminates TLS itself, and it sets nothing but a certificate and
its key (app/core/web_tls.py), so the image's OpenSSL chooses the key exchange. OpenSSL 3.5 prefers
X25519MLKEM768 (ML-KEM-768 with X25519), which current browsers offer. tests/test_web_tls_defaults.py
fails when the code could narrow that; this test shows the result in the image that was built.

It runs in a throwaway container made from the image of the running stack's web container
(VAULT_API_CONTAINER, vault-api by default), on that container's loopback:

* the web server's TLS starts as app.api.api_server starts it: uvicorn with the settings of
  app.core.web_tls and the server's other settings, on a certificate made for the run;
* app.core.tls_probe, which `dockvault.py status` runs, reports the group the image's own default
  client gets, and, as a control, x25519 for a client an OPENSSL_CONF file limits to x25519;
* the OpenSSL command-line client, which the image does not carry, is added with apk after the server
  has started, so the server runs on the image's own OpenSSL whatever the package repository serves;
* `openssl s_client` with its default groups must negotiate X25519MLKEM768 over TLS 1.3, and, as the
  negative control, a client offering x25519 alone must get x25519: the server does not name the
  hybrid whatever is asked, and the output is read right.

Adding the client needs the package repository. Where it cannot be reached the s_client checks skip,
except in CI, where they fail: a skip there would leave the image unchecked.
"""

import json
import os
import re
import subprocess
import uuid

import pytest

from conftest import skip_if_container_absent

pytestmark = pytest.mark.unit

HYBRID = 0x11EC

# Run as `python -B - APP_ROOT INSTALL OPENSSL`: the vault's code is at APP_ROOT, INSTALL is "apk" to add
# the OpenSSL client with apk (as root) or "none" when OPENSSL already names one. Prints one JSON line.
_SCRIPT = r'''
import datetime, json, os, socket, ssl, subprocess, sys, tempfile, threading, time, types

app_root, install, openssl = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, app_root)
result = {"server_openssl": ssl.OPENSSL_VERSION}

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(hours=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256()))
folder = tempfile.mkdtemp()
cert_path, key_path = os.path.join(folder, "cert.pem"), os.path.join(folder, "key.pem")
with open(cert_path, "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))
with open(key_path, "wb") as f:
    f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))

import uvicorn
from app.core import web_tls, websocket_guard

async def app(scope, receive, send):
    if scope["type"] == "http":
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

settings = types.SimpleNamespace(api_use_https=True, api_ssl_certfile=cert_path, api_ssl_keyfile=key_path)
listener = socket.create_server(("127.0.0.1", 0))
port = listener.getsockname()[1]
# As app.api.api_server starts the web server (tests/test_web_tls_defaults.py holds that call to these).
config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", server_header=False,
                        proxy_headers=False, **websocket_guard.server_options(), **web_tls.server_options(settings))
server = uvicorn.Server(config)
thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
thread.start()
deadline = time.monotonic() + 30
while not server.started and time.monotonic() < deadline:
    time.sleep(0.05)
result["server_started"] = bool(server.started)

def run(command, env=None, timeout=60):
    try:
        ran = subprocess.run(command, cwd=app_root, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                             text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"code": None, "out": "", "err": "%s: %s" % (type(exc).__name__, exc)}
    return {"code": ran.returncode, "out": ran.stdout[-6000:], "err": ran.stderr[-3000:]}

def probe(env=None):
    return run([sys.executable, "-B", "-m", "app.core.tls_probe", "--port", str(port)], env=env)

limited = os.path.join(folder, "x25519-only.cnf")
with open(limited, "w") as f:
    f.write("openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n[ssl_sect]\n"
            "system_default = system_default_sect\n[system_default_sect]\nGroups = X25519\n")
result["probe_default"] = probe()
result["probe_x25519"] = probe(dict(os.environ, OPENSSL_CONF=limited))

if install == "apk":
    # Without the image's one-second, one-attempt DNS limit, which suits the vault's own lookups and not a
    # package download; and again after a failure, which is the network's more often than the repository's.
    quiet_env = {k: v for k, v in os.environ.items() if k != "RES_OPTIONS"}
    for attempt in range(3):
        result["install"] = run(["apk", "add", "--no-cache", "--quiet", "openssl"], env=quiet_env, timeout=240)
        if result["install"]["code"] == 0:
            break
        time.sleep(3)
else:
    result["install"] = {"code": 0, "out": "", "err": ""}
if result["install"]["code"] == 0:
    result["client_openssl"] = run([openssl, "version"])
    target = ["-connect", "127.0.0.1:%d" % port, "-servername", "localhost"]
    result["s_client_default"] = run([openssl, "s_client"] + target)
    result["s_client_x25519"] = run([openssl, "s_client", "-groups", "X25519"] + target)
    result["s_client_hybrid"] = run([openssl, "s_client", "-groups", "X25519MLKEM768"] + target)

server.should_exit = True
thread.join(15)
print(json.dumps(result))
'''


def negotiated(ran):
    """(protocol, group) that `openssl s_client` reports, lower-cased; None for what it does not report."""
    text = (ran or {}).get("out", "")
    group = re.search(r"^Negotiated TLS1\.3 group: (\S+)", text, re.M) or re.search(r"^(?:Peer|Server) Temp Key: (\w+)", text, re.M)
    protocol = re.search(r"^\s*Protocol\s*:\s*(\S+)", text, re.M) or re.search(r"^New, (TLSv[\d.]+), Cipher", text, re.M)
    return (protocol.group(1) if protocol else None), (group.group(1).lower() if group else None)


def probe_report(ran):
    lines = [line for line in (ran or {}).get("out", "").splitlines() if line.strip()]
    return json.loads(lines[-1]) if lines else None


def test_the_s_client_output_is_read_as_openssl_prints_it():
    # The two forms OpenSSL 3.5 prints: a TLS 1.3 session with its group line, and the summary lines.
    tls13 = {"out": "CONNECTED(00000003)\n---\nNegotiated TLS1.3 group: X25519MLKEM768\n---\n"
                    "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"}
    assert negotiated(tls13) == ("TLSv1.3", "x25519mlkem768")
    older = {"out": "Server Temp Key: X25519, 253 bits\n---\nSSL-Session:\n    Protocol  : TLSv1.2\n"}
    assert negotiated(older) == ("TLSv1.2", "x25519")
    assert negotiated({"out": "write:errno=104\n"}) == (None, None)


@pytest.fixture(scope="module")
def in_the_image():
    """What the script above found in a throwaway container made from the running stack's image (one run)."""
    container = os.environ.get("VAULT_API_CONTAINER", "vault-api")
    try:
        found = subprocess.run(["docker", "container", "inspect", "-f", "{{.Image}}", container],
                               capture_output=True, text=True, timeout=60)
    except FileNotFoundError as exc:
        pytest.skip(f"docker unavailable: {exc}")
    skip_if_container_absent(found, container)
    assert found.returncode == 0, found.stderr[-1500:]
    image = found.stdout.strip()
    name = "dv-tls-check-" + uuid.uuid4().hex[:12]
    command = ["docker", "run", "--rm", "-i", "--pull", "never", "--name", name, "--user", "0",
               "--entrypoint", "python", "--workdir", "/app", image, "-B", "-", "/app", "apk", "openssl"]
    try:
        ran = subprocess.run(command, input=_SCRIPT, capture_output=True, text=True, timeout=480)
    except subprocess.TimeoutExpired as exc:
        pytest.fail(f"the check did not finish within {exc.timeout} s")
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=60)
    assert ran.returncode == 0, (ran.stderr or ran.stdout)[-3000:]
    result = json.loads(ran.stdout.strip().splitlines()[-1])
    assert result["server_started"], result
    return result


def _client_or_skip(result):
    if result["install"]["code"] != 0:
        reason = "the OpenSSL client could not be added to the throwaway container: %s" % (
            result["install"]["err"] or result["install"]["out"])[-500:]
        if os.environ.get("CI"):
            pytest.fail(reason + " (in CI this check must run)")
        pytest.skip(reason)


@pytest.mark.docker
def test_the_image_serves_tls_on_an_openssl_with_the_hybrid_groups(in_the_image):
    version = re.search(r"OpenSSL (\d+)\.(\d+)\.(\d+)", in_the_image["server_openssl"])
    assert version and tuple(int(v) for v in version.groups()) >= (3, 5, 0), in_the_image["server_openssl"]


@pytest.mark.docker
def test_a_default_client_negotiates_the_hybrid_group(in_the_image):
    _client_or_skip(in_the_image)
    ran = in_the_image["s_client_default"]
    assert negotiated(ran) == ("TLSv1.3", "x25519mlkem768"), (in_the_image["client_openssl"], ran)


@pytest.mark.docker
def test_a_client_offering_only_x25519_gets_x25519(in_the_image):
    _client_or_skip(in_the_image)
    ran = in_the_image["s_client_x25519"]
    assert negotiated(ran) == ("TLSv1.3", "x25519"), ran


@pytest.mark.docker
def test_a_client_offering_only_the_hybrid_gets_it(in_the_image):
    _client_or_skip(in_the_image)
    ran = in_the_image["s_client_hybrid"]
    assert negotiated(ran) == ("TLSv1.3", "x25519mlkem768"), ran


@pytest.mark.docker
def test_the_probe_reports_the_group_the_images_default_client_gets(in_the_image):
    report = probe_report(in_the_image["probe_default"])
    assert report and report["ok"] and report["serves_tls"] is True, in_the_image["probe_default"]
    assert (report["group_id"], report["hybrid"], report["tls_version"]) == (HYBRID, True, "TLSv1.3"), report


@pytest.mark.docker
def test_the_probe_reports_x25519_for_a_client_limited_to_it(in_the_image):
    # Control: the same probe, its client limited to x25519 by an OpenSSL configuration file, says x25519.
    limited = probe_report(in_the_image["probe_x25519"])
    assert limited and limited["ok"] and limited["serves_tls"] is True, in_the_image["probe_x25519"]
    assert (limited["group"], limited["hybrid"], limited["tls_version"]) == ("x25519", False, "TLSv1.3"), limited
