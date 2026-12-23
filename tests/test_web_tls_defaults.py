"""The vault's own HTTPS keeps the default key exchange groups, ciphers and protocol versions.

With API_USE_HTTPS=true the web server terminates TLS itself, and it passes uvicorn a certificate and
its key and nothing else, so OpenSSL's defaults choose the key exchange group. Since OpenSSL 3.5 they
prefer the post-quantum hybrid X25519MLKEM768, which current browsers offer. A single call that narrows the
groups would take that away without a sign, and Python before 3.15 cannot read a server's group list
back to show it. So this test fails when the code could narrow them:

* the server is started in one place, which takes its TLS settings from app.core.web_tls only, and
  those are a certificate and a key;
* nothing in the application, its launchers, the image or the compose files calls set_ecdh_curve,
  set_groups or set_ciphers, lowers the maximum protocol version, passes uvicorn ssl_ciphers,
  ssl_version or ssl_context_factory, or names OPENSSL_CONF or the system openssl.cnf; each pattern
  has a control below that the scan catches;
* the context uvicorn builds from those settings equals a plain server context, the standard library's
  SSLContext(PROTOCOL_TLS_SERVER) with the certificate loaded and nothing set (the same ciphers,
  versions and options), accepts every classical group the plain one accepts, and gives a default
  client the group the plain one gives (read by app.core.tls_probe). These need uvicorn, which
  the full lock installs.

tests/test_tls_hybrid_group.py then shows, in the image, that a default client negotiates
X25519MLKEM768 with the server started this way.
"""

import ast
import re
import socket
import ssl
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core import tls_probe, web_tls, websocket_guard

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent

# Where the web server is started and configured: every Python file of the application, the two
# launchers and the host tool (which writes .env, and so the container's environment).
PYTHON_SOURCES = sorted((ROOT / "app").rglob("*.py")) + [ROOT / "run_combined.py", ROOT / "docker-entrypoint.py",
                                                       ROOT / "dockvault.py"]
# What sets the container's environment and files.
OTHER_SOURCES = [ROOT / "Dockerfile", ROOT / ".env.example", ROOT / "docker-compose.yml",
                 ROOT / "docker-compose.secure.yml"] + sorted((ROOT / "deploy").glob("*.yml"))

NARROWING_CALLS = {"set_ecdh_curve": "replaces the whole group list with one classical curve",
                   "set_groups": "replaces OpenSSL's group list",
                   "set_ciphers": "replaces the default cipher choice"}
NARROWING_SETTINGS = {"ssl_ciphers": "a cipher string for the server",
                      "ssl_version": "a protocol for the server other than PROTOCOL_TLS_SERVER",
                      "ssl_context_factory": "a context built by code that can narrow anything"}
NARROWING_NAMES = {"OP_NO_TLSv1_3": "turns TLS 1.3, and with it every hybrid group, off",
                   "PROTOCOL_TLSv1": "a protocol below TLS 1.3",
                   "PROTOCOL_TLSv1_1": "a protocol below TLS 1.3",
                   "PROTOCOL_TLSv1_2": "a protocol below TLS 1.3"}
NARROWING_TEXT = re.compile(r"OPENSSL_CONF|openssl\.cnf|set1_groups|set1_curves|SSL_CTX_set_cipher")


def _docstrings(tree):
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                found.add(id(first.value))
    return found


def narrowing_in_python(source, name="<source>"):
    """Every place in a Python source that could narrow the server's key exchange: (where, what, why)."""
    tree = ast.parse(source)
    skip = _docstrings(tree)
    found = []
    for node in ast.walk(tree):
        where = "%s:%s" % (name, getattr(node, "lineno", "?"))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in NARROWING_CALLS:
            found.append((where, node.func.attr + "()", NARROWING_CALLS[node.func.attr]))
        if isinstance(node, ast.keyword) and node.arg in NARROWING_SETTINGS:
            found.append((where, node.arg + "=", NARROWING_SETTINGS[node.arg]))
        if isinstance(node, ast.keyword) and node.arg and NARROWING_TEXT.search(node.arg):
            found.append((where, NARROWING_TEXT.search(node.arg).group(0),
                          "an OpenSSL configuration that can narrow the groups"))
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Attribute) and target.attr == "maximum_version":
                    found.append((where, "maximum_version", "a maximum protocol version (the hybrids are TLS 1.3)"))
        name_of = node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else None
        if name_of in NARROWING_NAMES:
            found.append((where, name_of, NARROWING_NAMES[name_of]))
        elif name_of and NARROWING_TEXT.search(name_of):
            found.append((where, NARROWING_TEXT.search(name_of).group(0), "an OpenSSL call that can narrow the groups"))
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip:
            if node.value in NARROWING_SETTINGS:
                found.append((where, repr(node.value), NARROWING_SETTINGS[node.value]))
            elif NARROWING_TEXT.search(node.value):
                found.append((where, NARROWING_TEXT.search(node.value).group(0),
                              "an OpenSSL configuration or call that can narrow the groups"))
    return found


def narrowing_in_text(text, name="<file>"):
    """Lines of a Dockerfile, compose file or env file that set or name an OpenSSL configuration."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        hit = NARROWING_TEXT.search(line)
        if hit:
            found.append(("%s:%s" % (name, number), hit.group(0), "an OpenSSL configuration that can narrow the groups"))
    return found


def test_the_web_server_is_given_a_certificate_and_its_key_and_nothing_else():
    on = SimpleNamespace(api_use_https=True, api_ssl_certfile="/c/cert.pem", api_ssl_keyfile="/c/key.pem")
    assert web_tls.server_options(on) == {"ssl_certfile": "/c/cert.pem", "ssl_keyfile": "/c/key.pem"}
    assert web_tls.server_options(SimpleNamespace(api_use_https=False)) == {}
    assert not [key for key in websocket_guard.server_options() if key.startswith("ssl")]


def test_both_server_starts_take_their_tls_settings_from_web_tls_only():
    """The web process (api_server.py) and the administration's own process (admin_server.py) both start uvicorn
    with uvicorn_options() alone, and uvicorn_options() takes its TLS settings from web_tls.server_options()."""
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    admin_tree = ast.parse((ROOT / "app" / "api" / "admin_server.py").read_text(encoding="utf-8"))
    runs = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and ast.unparse(node.func) == "uvicorn.run"]
    configs = [node for node in ast.walk(admin_tree)
               if isinstance(node, ast.Call) and ast.unparse(node.func) == "uvicorn.Config"]
    assert len(runs) == 1, "expected exactly one uvicorn.run"
    assert len(configs) == 1, "expected exactly one uvicorn.Config"
    for start, owner in ((runs[0], ""), (configs[0], "api.")):
        named = [k.arg for k in start.keywords if k.arg and k.arg.startswith("ssl")]
        assert not named, "TLS settings passed to a server start beside web_tls.server_options: %s" % named
        spread = [ast.unparse(k.value.func) for k in start.keywords
                  if k.arg is None and isinstance(k.value, ast.Call)]
        assert spread == [owner + "uvicorn_options"], spread
        assert len([k for k in start.keywords if k.arg is None]) == 1
    options = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "uvicorn_options"]
    assert len(options) == 1
    returned = [node.value for node in ast.walk(options[0]) if isinstance(node, ast.Return)]
    assert len(returned) == 1 and isinstance(returned[0], ast.Call)
    named = [k.arg for k in returned[0].keywords if k.arg and k.arg.startswith("ssl")]
    assert not named, "TLS settings set in uvicorn_options beside web_tls.server_options: %s" % named
    spread = sorted(ast.unparse(k.value) for k in returned[0].keywords if k.arg is None)
    assert spread == ["request_guard.server_options()", "ssl_config", "websocket_guard.server_options()"], spread
    assigned = [ast.unparse(node.value) for node in ast.walk(tree) if isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "ssl_config" for t in node.targets)]
    assert assigned == ["web_tls.server_options(settings)"], assigned
    # Nothing else in the application builds a server of its own (test_websocket_guard.py holds the launchers
    # and the compose files to the same start).
    others = [str(p.relative_to(ROOT)) for p in (ROOT / "app").rglob("*.py")
              if p.name not in ("api_server.py", "admin_server.py")
              and re.search(r"uvicorn\.(run|Config|Server)\(|from uvicorn import", p.read_text(encoding="utf-8"))]
    assert not others, others


def test_nothing_narrows_the_key_exchange():
    found = []
    for path in PYTHON_SOURCES:
        found += narrowing_in_python(path.read_text(encoding="utf-8"), path.relative_to(ROOT).as_posix())
    for path in OTHER_SOURCES:
        if path.exists():
            found += narrowing_in_text(path.read_text(encoding="utf-8"), path.relative_to(ROOT).as_posix())
    assert not found, (
        "these could narrow the web server's TLS key exchange groups, ciphers or versions, and so drop the "
        "post-quantum hybrid group without a sign (app/core/web_tls.py):\n"
        + "\n".join("  %s  %s: %s" % hit for hit in found))
    # Control: the scan read real files, and the launcher it covers exists.
    assert len(PYTHON_SOURCES) > 100 and (ROOT / "deploy" / "docker-compose.secure.yml") in OTHER_SOURCES


@pytest.mark.parametrize("source, what", [
    ("ctx.set_ecdh_curve('prime256v1')", "set_ecdh_curve()"),
    ("context.set_groups('X25519')", "set_groups()"),
    ("ctx.set_ciphers('ECDHE+AESGCM')", "set_ciphers()"),
    ("uvicorn.run(app, ssl_ciphers='TLSv1')", "ssl_ciphers="),
    ("uvicorn.Config(app, ssl_version=5)", "ssl_version="),
    ("uvicorn.run(app, ssl_context_factory=build)", "ssl_context_factory="),
    ("options = {'ssl_ciphers': 'TLSv1'}", "'ssl_ciphers'"),
    ("ctx.maximum_version = ssl.TLSVersion.TLSv1_2", "maximum_version"),
    ("ctx.options |= ssl.OP_NO_TLSv1_3", "OP_NO_TLSv1_3"),
    ("ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)", "PROTOCOL_TLSv1_2"),
    ("os.environ['OPENSSL_CONF'] = '/tmp/groups.cnf'", "OPENSSL_CONF"),
    ("os.environ.setdefault('OPENSSL_CONF', path)", "OPENSSL_CONF"),
    ("env = dict(os.environ, OPENSSL_CONF=path)", "OPENSSL_CONF"),
    ("lib.SSL_CTX_set1_groups_list(ctx, b'X25519')", "set1_groups"),
])
def test_the_scan_catches_each_way_to_narrow(source, what):
    found = narrowing_in_python(source)
    assert what in [hit[1] for hit in found], found


def test_the_scan_leaves_alone_what_does_not_narrow():
    source = '''"""A docstring may name OPENSSL_CONF and set_ecdh_curve to explain them."""
import ssl
context = ssl.create_default_context()
context.minimum_version = ssl.TLSVersion.TLSv1_2
server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server.load_cert_chain("cert.pem", "key.pem")
uvicorn.run(app, ssl_certfile="cert.pem", ssl_keyfile="key.pem", **ssl_config)
'''
    assert narrowing_in_python(source) == []


def test_the_text_scan_reads_lines_and_skips_comments():
    text = "# OPENSSL_CONF is not set here\nENV RES_OPTIONS=x\n    environment:\n      OPENSSL_CONF: /etc/groups.cnf\n"
    assert [hit[0] for hit in narrowing_in_text(text, "f")] == ["f:4"]
    assert narrowing_in_text("RUN sed -i s/x/y/ /etc/ssl/openssl.cnf\n", "Dockerfile")[0][1] == "openssl.cnf"


# --- the context uvicorn builds (needs uvicorn) ----------------------------------------------------------

@pytest.fixture(scope="module")
def certificate():
    import _mail_tls_server as certs
    cert, key = certs.server_certificate(["localhost", "127.0.0.1"])
    folder = Path(tempfile.mkdtemp())
    (folder / "cert.pem").write_bytes(certs.certificate_pem(cert))
    (folder / "key.pem").write_bytes(certs.key_pem(key))
    return SimpleNamespace(api_use_https=True, api_ssl_certfile=str(folder / "cert.pem"),
                           api_ssl_keyfile=str(folder / "key.pem"))


async def _app(scope, receive, send):  # pragma: no cover - no request reaches it
    raise AssertionError("no request is made")


@pytest.fixture(scope="module")
def contexts(certificate):
    """(the context uvicorn builds from the vault's settings, a plain server context with nothing set)."""
    uvicorn = pytest.importorskip("uvicorn")
    config = uvicorn.Config(_app, host="127.0.0.1", port=0, log_config=None, server_header=False,
                            proxy_headers=False, **websocket_guard.server_options(),
                            **web_tls.server_options(certificate))
    config.load()
    plain = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    plain.load_cert_chain(certificate.api_ssl_certfile, certificate.api_ssl_keyfile)
    return config.ssl, plain


def test_uvicorn_builds_the_same_context_as_a_plain_server_context(contexts):
    vault, plain = contexts
    assert isinstance(vault, ssl.SSLContext)
    assert [c["name"] for c in vault.get_ciphers()] == [c["name"] for c in plain.get_ciphers()]
    assert (vault.protocol, vault.minimum_version, vault.maximum_version, vault.options, vault.verify_mode) == \
        (plain.protocol, plain.minimum_version, plain.maximum_version, plain.options, plain.verify_mode)
    if hasattr(plain, "get_groups"):                  # Python 3.15 can read the group list itself
        assert vault.get_groups() == plain.get_groups()


class _Server:
    """Completes a handshake with each connection on 127.0.0.1, one at a time, until closed."""

    def __init__(self, context):
        self.context = context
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
                    with self.context.wrap_socket(conn, server_side=True) as tls:
                        tls.recv(1)
                except (OSError, ssl.SSLError):
                    pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.sock.close()
        self.thread.join(5)


def _connects_with_only(port, curve, trusted):
    client = ssl.create_default_context(cafile=trusted)
    client.set_ecdh_curve(curve)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            with client.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(b"x")
                return tls.version()
    except (OSError, ssl.SSLError):
        return None


@pytest.mark.parametrize("curve", ["X25519", "prime256v1", "secp384r1", "secp521r1", "X448"])
def test_a_client_limited_to_one_classical_group_fares_as_with_a_plain_server_context(contexts, certificate, curve):
    vault, plain = contexts
    with _Server(vault) as server:
        got = _connects_with_only(server.port, curve, certificate.api_ssl_certfile)
    with _Server(plain) as server:
        expected = _connects_with_only(server.port, curve, certificate.api_ssl_certfile)
    assert got == expected, (curve, got, expected)


def test_the_plain_context_accepts_the_common_groups(contexts, certificate):
    # Control: the comparison above is between servers that connect, not two that refuse everyone.
    _, plain = contexts
    with _Server(plain) as server:
        assert _connects_with_only(server.port, "X25519", certificate.api_ssl_certfile) == "TLSv1.3"
        assert _connects_with_only(server.port, "prime256v1", certificate.api_ssl_certfile) == "TLSv1.3"


def test_a_default_client_gets_the_group_a_plain_server_context_gives(contexts):
    vault, plain = contexts
    with _Server(vault) as server:
        got = tls_probe.probe("127.0.0.1", server.port, timeout=10)
    with _Server(plain) as server:
        expected = tls_probe.probe("127.0.0.1", server.port, timeout=10)
    assert got["answer"] == expected["answer"] == "tls"
    assert (got["group"], got["tls_version"]) == (expected["group"], expected["tls_version"]), (got, expected)
    if ssl.OPENSSL_VERSION_INFO >= (3, 5):            # this machine's OpenSSL has the hybrid groups
        assert got["group"] == "X25519MLKEM768", got
