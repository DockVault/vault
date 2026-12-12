"""`dockvault.py status` says which key exchange a default client negotiates with the vault's own HTTPS.

It runs app.core.tls_probe in the running web container, whichever of the two layouts is up, and turns
the probe's JSON into plain sentences:

* the vault serves HTTPS itself and a default client gets the post-quantum hybrid X25519MLKEM768;
* it serves HTTPS itself with a classical group, and why: an image whose OpenSSL is older than 3.5, or
  something given to the deployment that narrows the groups;
* it serves plain HTTP, so HTTPS ends at a reverse proxy, and the proxy decides;
* TRUSTED_PROXIES is set, so browsers may reach it through a proxy that decides;
* the check could not run, or the container's image is older than the check.

Offline: the container is a stand-in. One test feeds the sentences the JSON the real probe prints
against a TLS server and a plain HTTP server on this machine's loopback, so the two halves agree on
the format. tests/test_tls_hybrid_group.py runs the probe in the image.
"""
import importlib.util
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("dockvault_web_tls_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

ESC = chr(27)
HYBRID = {"ok": True, "answer": "tls", "serves_tls": True, "tls_version": "TLSv1.3", "group": "X25519MLKEM768",
          "group_id": 0x11EC, "hybrid": True, "client_openssl": "OpenSSL 3.5.9 29 Sep 2026", "trusted_proxies": False}


class _Proc:
    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def _said(answer):
    return " ".join(text for text, _colour in dv.describe_web_tls(answer))


def _colours(answer):
    return [colour for _text, colour in dv.describe_web_tls(answer)]


def test_the_hybrid_is_named_as_post_quantum():
    said = _said(HYBRID)
    assert "serves HTTPS itself" in said and "X25519MLKEM768 over TLSv1.3" in said
    assert "post-quantum hybrid" in said and "OpenSSL 3.5.9" in said
    assert _colours(HYBRID) == ["green"]


def test_a_classical_group_on_a_current_openssl_points_at_the_deployment():
    answer = dict(HYBRID, group="x25519", group_id=0x1D, hybrid=False)
    said = _said(answer)
    assert "x25519 over TLSv1.3" in said and "classical key exchange" in said
    assert "narrows the groups" in said and "update the image" not in said
    assert _colours(answer) == ["yellow", "yellow"]


def test_a_classical_group_on_an_old_openssl_asks_for_a_newer_image():
    answer = dict(HYBRID, group="x25519", group_id=0x1D, hybrid=False, client_openssl="OpenSSL 3.3.2 3 Sep 2024")
    said = _said(answer)
    assert "older than 3.5" in said and "python dockvault.py update" in said and "narrows" not in said


def test_the_menu_names_the_line_status_prints():
    label = dict(dv.MENU)["status"]
    assert label.endswith(", HTTPS key exchange"), label
    assert "TLS key exchange" not in label, label
    for answer in (None, HYBRID, dict(HYBRID, group="x25519", group_id=0x001D, hybrid=False)):
        assert dv.describe_web_tls(answer)[0][0].startswith("HTTPS key exchange: "), answer


def test_plain_http_says_the_proxy_decides():
    answer = {"ok": True, "answer": "http", "serves_tls": False, "trusted_proxies": True}
    said = _said(answer)
    assert "plain HTTP" in said and "reverse proxy" in said and "proxy decides the key exchange" in said
    assert "Post-quantum key exchange" in said
    # The vault itself negotiates nothing here, so no group, and no second proxy sentence.
    assert "negotiates" not in said and len(dv.describe_web_tls(answer)) == 1


def test_a_trusted_proxy_is_mentioned_beside_the_vaults_own_tls():
    said = _said(dict(HYBRID, trusted_proxies=True))
    assert "X25519MLKEM768" in said and "TRUSTED_PROXIES is set" in said and "the proxy decides" in said


@pytest.mark.parametrize("answer, words", [
    (None, "not checked"),
    ({"ok": False, "error": "could not connect to 127.0.0.1:8000 (ConnectionRefusedError)"}, "could not reach"),
    ({"ok": True, "answer": "closed", "serves_tls": None}, "could not be read (closed)"),
])
def test_what_is_said_when_there_is_no_key_exchange_to_report(answer, words):
    said = _said(answer)
    assert words in said and "X25519MLKEM768" not in said


def test_text_from_the_container_cannot_act_on_the_terminal():
    hostile = "X25519{0}]0;owned{1}MLKEM768{0}[2J".format(ESC, chr(7))
    said = _said(dict(HYBRID, group=hostile, client_openssl="OpenSSL{0}[31m 3.5.9".format(ESC)))
    assert ESC not in said and chr(7) not in said


def _hostile(field):
    """Visible text naming the field, around a window-title set, a screen clear and an 8-bit control sequence."""
    return "seen-{1}{0}]0;owned{2}{0}[2J{3}31m-{1}".format(ESC, field, chr(7), chr(0x9B))


# Every field of the probe's answer that a sentence prints, each in an answer that reaches that sentence.
@pytest.mark.parametrize("field, answer", [
    ("error", {"ok": False, "error": _hostile("error")}),
    ("answer", {"ok": True, "answer": _hostile("answer"), "serves_tls": None}),
    ("group", dict(HYBRID, group=_hostile("group"))),
    ("tls_version", dict(HYBRID, tls_version=_hostile("tls_version"))),
    ("client_openssl", dict(HYBRID, client_openssl=_hostile("client_openssl"))),
    ("group", dict(HYBRID, hybrid=False, group=_hostile("group"))),
    ("tls_version", dict(HYBRID, hybrid=False, tls_version=_hostile("tls_version"))),
    ("client_openssl", dict(HYBRID, hybrid=False, client_openssl=_hostile("client_openssl"))),
], ids=["error", "answer", "group", "tls_version", "client_openssl", "classical-group", "classical-tls_version",
        "classical-client_openssl"])
def test_no_field_from_the_container_reaches_the_terminal_with_its_controls(field, answer):
    said = _said(answer)
    # The field is printed (so this case reaches its sentence), and nothing but its visible text is.
    assert "seen-%s" % field in said, said
    assert not [ch for ch in said if not (ch.isprintable() or ch == " ")], repr(said)
    assert "owned" not in said and "[2J" not in said, repr(said)


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    return dv.DockVault(dv.Palette(False))


@pytest.mark.parametrize("profiles, service", [("combined", "vault"), ("split", "vault-api")])
def test_status_asks_the_web_service_of_the_layout_that_is_up(app, monkeypatch, capsys, profiles, service):
    seen = []

    def run_dc(*args, **_kw):
        seen.append(args)
        return _Proc(0, "starting\n" + json.dumps(HYBRID) + "\n")

    monkeypatch.setattr(app, "_load_env", lambda: {"COMPOSE_PROFILES": profiles})
    monkeypatch.setattr(app, "_print_status", lambda p: True)
    monkeypatch.setattr(app, "_run_dc", run_dc)
    app.status()
    assert seen == [("exec", "-T", service, "python", "-B", "-m", "app.core.tls_probe")]
    assert "X25519MLKEM768 over TLSv1.3" in capsys.readouterr().out


def test_status_checks_nothing_when_the_containers_were_not_listed(app, monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(app, "_load_env", lambda: {})
    monkeypatch.setattr(app, "_print_status", lambda p: None)
    monkeypatch.setattr(app, "_run_dc", lambda *a, **k: seen.append(a))
    app.status()
    assert seen == [] and "HTTPS key exchange" not in capsys.readouterr().out


def test_status_says_not_checked_when_the_container_does_not_answer(app, monkeypatch, capsys):
    monkeypatch.setattr(app, "_load_env", lambda: {})
    monkeypatch.setattr(app, "_print_status", lambda p: True)
    monkeypatch.setattr(app, "_run_dc", lambda *a, **k: _Proc(1, "", "service \"vault\" is not running"))
    app.status()
    assert "HTTPS key exchange: not checked" in capsys.readouterr().out


@pytest.mark.parametrize("profiles, running", [("combined", ("vault",)), ("split", ("vault-api", "vault-sftp"))])
def test_status_checks_https_once_and_only_inside_the_web_container(app, monkeypatch, capsys, tmp_path, profiles,
                                                                    running):
    """status has one HTTPS check: the web container's. This host connects to no port of the deployment, whatever
    .env publishes, so the host's own OpenSSL never decides what is said."""
    app.root = str(tmp_path)
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=%s\n" % profiles, encoding="utf-8")
    env = {"COMPOSE_PROFILES": profiles, "ALLOWED_HOSTS": "vault.example.com", "WEB_HOST_PORT": "8443",
           "RUN_SFTP": "true"}
    monkeypatch.setattr(app, "_load_env", lambda: dict(env))
    monkeypatch.setattr(app, "_passkey_addresses", lambda: None)
    monkeypatch.setattr(dv, "cert_self_issued", lambda path: False)
    monkeypatch.setattr(dv, "container_running", lambda name, run=None: name in running)
    monkeypatch.setattr(dv, "container_exists", lambda name: True)

    def no_connection(*_a, **_k):
        raise AssertionError("status connected from the host")
    monkeypatch.setattr(socket, "create_connection", no_connection)
    monkeypatch.setattr(socket.socket, "connect", no_connection)
    asked = []

    def run_dc(*args, **_kw):
        asked.append(args)
        return _Proc(0, json.dumps(HYBRID) + "\n" if args[:1] == ("exec",) else "")
    monkeypatch.setattr(app, "_run_dc", run_dc)
    app.status()
    out = capsys.readouterr().out
    lines = [line for line in out.splitlines() if "HTTPS key exchange" in line]
    assert len(lines) == 1, out
    assert lines[0].startswith("  HTTPS key exchange: the vault serves HTTPS itself") and "X25519MLKEM768" in lines[0]
    assert [a for a in asked if a[:1] == ("exec",)] == [("exec", "-T", "vault-api" if profiles == "split" else "vault",
                                                        "python", "-B", "-m", "app.core.tls_probe")]
    assert "Web TLS" not in out
    # The host-side probe and its pieces are gone from the tool.
    for name in ("tls_hybrid_probe", "tls_probe_target", "tls_hybrid_status_line", "TLS_PROXY_NOTE"):
        assert not hasattr(dv, name), name


def test_print_status_reports_whether_it_listed_the_containers(app, monkeypatch, tmp_path):
    app.root = str(tmp_path)
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=combined\n", encoding="utf-8")
    monkeypatch.setattr(app, "_run_dc", lambda *a, **k: _Proc(0))
    assert app._print_status("combined") is True
    monkeypatch.setattr(app, "_run_dc", lambda *a, **k: (_ for _ in ()).throw(OSError("no compose")))
    assert app._print_status("combined") is False
    (tmp_path / ".env").unlink()
    monkeypatch.setattr(dv, "container_exists", lambda name: False)
    assert not app._print_status("combined")


# --- the real probe's JSON, read by the real sentences --------------------------------------------------

def _serve(context=None, reply=None):
    sock = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(10)
                try:
                    if reply is not None:
                        conn.recv(4096)
                        conn.sendall(reply)
                    else:
                        with context.wrap_socket(conn, server_side=True):
                            pass
                except (OSError, ssl.SSLError):
                    pass

    threading.Thread(target=serve, daemon=True).start()
    return sock


def _real_probe(port):
    ran = subprocess.run([sys.executable, "-B", "-m", "app.core.tls_probe", "--port", str(port)], cwd=ROOT,
                         capture_output=True, text=True, timeout=60)
    return dv.parse_operator_answer(ran.stdout)


def test_the_real_probe_and_the_sentences_agree():
    import _mail_tls_server as certs
    cert, key = certs.server_certificate(["localhost", "127.0.0.1"])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certs.write_chain(tempfile.mkdtemp(), key, cert))
    context.set_ecdh_curve("secp384r1")
    tls_server = _serve(context=context)
    http_server = _serve(reply=b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
    try:
        tls_said = _said(_real_probe(tls_server.getsockname()[1]))
        http_said = _said(_real_probe(http_server.getsockname()[1]))
    finally:
        tls_server.close()
        http_server.close()
    assert "serves HTTPS itself" in tls_said and "secp384r1 over TLSv1.3" in tls_said
    assert "classical key exchange" in tls_said and ssl.OPENSSL_VERSION in tls_said
    assert "plain HTTP" in http_said and "proxy decides" in http_said
