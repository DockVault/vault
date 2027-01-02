"""The web container's healthcheck program (app/core/healthcheck.py) and where it is wired.

It must fail for exactly two reasons -- /health not answering 2xx, or the SFTP half in this container
reported down -- and pass everything else /health can say, including a degraded database or Redis
(restarting the container would not fix those).
"""

from __future__ import annotations

import ast
import datetime
import json
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml

from app.core import healthcheck

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]


def _answers(body=None, status=200, raises=None, seen=None):
    def ask(https, port):
        if seen is not None:
            seen.update(https=https, port=port)
        if raises is not None:
            raise raises
        return status, body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
    return ask


@pytest.mark.parametrize("sftp, healthy", [
    ("listening", True),
    ("disabled", True),        # a web-only vault
    ("external", True),        # split: another container's SFTP
    ("unresponsive", False),   # this container's SFTP half stopped beating
    ("unreachable", False),    # this container's SFTP half never started
])
def test_the_verdict_follows_the_sftp_half(sftp, healthy):
    body = {"status": "healthy", "database": "connected", "redis": "connected", "sftp": sftp}
    assert healthcheck.main(_answers(body)) == (0 if healthy else 1)


def test_a_degraded_database_still_passes():
    body = {"status": "degraded", "database": "disconnected", "redis": "connected", "sftp": "listening"}
    assert healthcheck.main(_answers(body)) == 0


@pytest.mark.parametrize("how", [
    dict(status=503, body={"status": "degraded", "sftp": "listening"}),
    dict(status=302, body={}),
    dict(body=b"not what it says"),
    dict(raises=ConnectionRefusedError()),
    dict(raises=TimeoutError()),
])
def test_no_2xx_answer_fails(how):
    assert healthcheck.main(_answers(**how)) == 1


@pytest.mark.parametrize("https, port", [("true", 8000), ("false", 8000), ("false", 9001)])
def test_it_asks_where_the_container_serves(monkeypatch, https, port):
    monkeypatch.setenv("API_USE_HTTPS", https)
    monkeypatch.setenv("API_PORT", str(port))
    seen = {}
    assert healthcheck.main(_answers({"sftp": "listening"}, seen=seen)) == 0
    assert seen == {"https": https == "true", "port": port}


def _serves(answer, tls=None, at="127.0.0.1", pause=0.01):
    """A server that answers one request with ``answer`` (None: with nothing at all) and says what it was asked."""
    listener, asked = socket.create_server((at, 0), family=socket.AF_INET6 if ":" in at else socket.AF_INET), []

    def serve():
        line, _ = listener.accept()
        with (tls.wrap_socket(line, server_side=True) if tls else line) as line:
            asked.append(line.recv(65536))
            try:
                for part in answer or ():
                    line.sendall(part)
                    time.sleep(pause)
            except OSError:                 # who asked has gone
                pass
            if answer is None:
                line.recv(1)
        listener.close()
    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1], asked


OK = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n"


@pytest.mark.parametrize("answer, verdict", [
    ([OK, b'{"status":"healthy",', b'"sftp":"listening"}'], 0),
    ([OK + b'{"sftp":"unresponsive"}'], 1),
    ([b"HTTP/1.1 503 Service Unavailable\r\n\r\n{}"], 1),
    ([OK + b'{"status":"healthy","sftp":"list'], 1),                # cut short
    ([OK], 1),
    ([b"HTTP/1.1 200 OK\r\ncontent-ty"], 1),
    ([b"what is this"], 1),
    ([OK + b'{"status":"' + b"x" * 200_000 + b'"}'], 1),
    ([], 1),
])
def test_a_real_answer_is_read_to_its_end(monkeypatch, answer, verdict):
    """In as many parts as it comes. Mutations: one read only; the status not looked at: caught."""
    port, asked = _serves(answer)
    monkeypatch.setenv("API_PORT", str(port))
    monkeypatch.setenv("API_USE_HTTPS", "false")
    assert healthcheck.main() == verdict
    assert asked[0].startswith(b"GET /health HTTP/1.") and f"Host: localhost:{port}\r\n".encode() in asked[0]


@pytest.mark.parametrize("answer", [None, [OK + b'{"status":"'] + [b"x"] * 1200 + [b'"}']],
                         ids=["nothing", "a byte at a time"])
def test_one_that_has_not_answered_in_time_is_not_healthy(monkeypatch, answer):
    """The time is for the whole answer. Mutation: a limit for each step only: caught."""
    port, _ = _serves(answer, pause=0.05)
    monkeypatch.setenv("API_PORT", str(port))
    monkeypatch.setenv("API_USE_HTTPS", "false")
    monkeypatch.setattr(healthcheck, "ANSWERS_WITHIN", 0.4)
    started = time.monotonic()
    assert healthcheck.main() == 1 and time.monotonic() - started < 30


def test_a_server_that_never_agrees_on_tls_is_not_waited_for(monkeypatch):
    port, _ = _serves(None)
    monkeypatch.setenv("API_PORT", str(port))
    monkeypatch.setenv("API_USE_HTTPS", "true")
    monkeypatch.setattr(healthcheck, "ANSWERS_WITHIN", 0.4)
    started = time.monotonic()
    assert healthcheck.main() == 1 and time.monotonic() - started < 30


@pytest.mark.parametrize("at", ["127.0.0.1", "::1"])
def test_it_is_found_on_either_address_of_localhost(monkeypatch, at):
    """Mutation: the first address only: caught."""
    if ":" in at:
        try:
            socket.create_server((at, 0), family=socket.AF_INET6).close()
        except OSError:
            pytest.skip("this machine has no IPv6")
    monkeypatch.setattr(healthcheck.socket, "getaddrinfo", lambda host, port, **_: [
        (socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("::1", port, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", port))][::1 if at == "127.0.0.1" else -1])
    port, _ = _serves([OK + b'{"sftp":"listening"}'], at=at)
    monkeypatch.setenv("API_PORT", str(port))
    monkeypatch.setenv("API_USE_HTTPS", "false")
    assert healthcheck.main() == 0


def test_over_https_the_certificate_is_not_asked_for_localhost(monkeypatch, tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("vault.example.com")]), critical=True)
                   .sign(key, hashes.SHA256()))
    both = tmp_path / "both.pem"
    both.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption())
                     + certificate.public_bytes(serialization.Encoding.PEM))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(both)
    port, asked = _serves([OK + b'{"sftp":"listening"}'], tls)
    monkeypatch.setenv("API_PORT", str(port))
    monkeypatch.setenv("API_USE_HTTPS", "true")
    assert healthcheck.main() == 0 and asked


def test_it_loads_no_web_client_and_tls_only_where_it_is_served():
    """They would double the memory it takes beside the vault twice a minute."""
    loaded = subprocess.run(
        [sys.executable, "-B", "-c", "import sys; import app.core.healthcheck, app.core.host_process; "
                                     "print(*sorted(sys.modules))"],
        cwd=ROOT, capture_output=True, text=True, check=True, timeout=60).stdout.split()
    assert "app.core.healthcheck" in loaded
    assert not {"ssl", "email", "http", "http.client", "urllib.request", "asyncio"} & set(loaded)


def test_it_imports_only_the_standard_library_and_the_one_step_that_makes_it_end_first():
    def imported(module, nodes):
        tree = ast.parse((ROOT / "app" / "core" / f"{module}.py").read_text(encoding="utf-8"))
        names = {a.name for n in nodes(tree) if isinstance(n, ast.Import) for a in n.names}
        return names | {f"{n.module}.{a.name}" for n in nodes(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
    names = imported("healthcheck", ast.walk)
    assert names == {"json", "os", "socket", "ssl", "sys", "time", "app.core.host_process"}, names
    # Loaded by it every half minute, so that one brings nothing else of the vault with it as it loads.
    names = imported("host_process", lambda tree: tree.body)
    assert names == {"__future__.annotations", "time", "typing.Optional"}, names


WEB_SERVICES = {
    "docker-compose.yml": ("vault-api",),                   # split is this file's only layout
    "docker-compose.secure.yml": ("vault", "vault-api"),    # combined, and split's web half
}


def test_the_image_carries_it_and_no_web_service_overrides_it():
    """The web check lives in the image, and every compose file leaves it there.

    A compose file that names the check pins a program to files an operator does not replace when an
    update or a rollback swaps only the image. That is how a rollback to a release without the
    program would run a check the image does not have: the container never turns healthy, and in
    the split layout vault-sftp, which waits on it, never starts. With no override, Docker runs the
    check of the image that is actually there.
    """
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r'^HEALTHCHECK .*\\\n\s+CMD \["python", "-B", "-m", "app\.core\.healthcheck"\]$',
                     dockerfile, re.M)
    for name, web in WEB_SERVICES.items():
        services = yaml.safe_load((ROOT / "deploy" / name).read_text(encoding="utf-8"))["services"]
        image_services = {s for s, v in services.items() if "DOCKVAULT_IMAGE" in str(v.get("image", ""))}
        assert image_services == set(web) | {"vault-sftp"}, (name, sorted(image_services))
        for service in web:
            assert "healthcheck" not in services[service], (
                f"{name}: {service} overrides the image's healthcheck")
        # vault-sftp is the one image service whose check differs from the image's, so it names it.
        assert services["vault-sftp"]["healthcheck"]["test"] == [
            "CMD", "python", "-B", "-m", "app.sftp.heartbeat"], name


def test_the_previous_release_must_turn_healthy_under_the_compose_files_under_test():
    """Scenario I runs the newest published image under this checkout's compose files: the pairing a
    rollback leaves. It must require Docker's verdict, not only an answering /health, because a
    check the older image lacks leaves /health answering and the container short of healthy."""
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "setup-matrix.yml").read_text(encoding="utf-8"))
    steps = [s for s in wf["jobs"]["scenarios"]["steps"]
             if s.get("name", "").startswith("Scenario I ") and "published release image" in s["name"]]
    assert len(steps) == 1
    run = steps[0]["run"]
    refused = run.index('! grep -q "did NOT report healthy" /tmp/setup-release.log')
    judged = run.index("{{.State.Health.Status}}' vault")
    assert run.index("dockvault.py setup") < refused < judged
    assert 'test "$state" = healthy' in run[judged:]
    assert judged < run.index("/health", judged)       # Docker's verdict, then the answering check


def test_the_setup_matrix_checks_docker_runs_the_images_check():
    """Live: Docker reports the image's program as the combined container's check, and calls the
    container healthy, before the freeze."""
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "setup-matrix.yml").read_text(encoding="utf-8"))
    steps = [s for s in wf["jobs"]["scenarios"]["steps"] if "frozen SFTP half" in s.get("name", "")]
    assert len(steps) == 1
    run = steps[0]["run"]
    inspected = run.index("{{json .Config.Healthcheck.Test}}")
    assert "*app.core.healthcheck*" in run[inspected:]
    healthy = run.index("{{.State.Health.Status}}")
    assert inspected < healthy < run.index("sig -STOP")


def test_health_reports_degraded_from_the_same_list():
    src = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    code = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith("#"))
    assert code.count("sftp in SFTP_DOWN") == 1
    assert 'sftp == "unreachable"' not in code
    assert healthcheck.SFTP_DOWN == ("unreachable", "unresponsive")


def test_the_real_deployment_is_frozen_and_thawed_in_the_setup_matrix():
    """The live proof runs on a real combined deployment in the setup matrix (a release gate): the
    SFTP process is stopped, /health must say unresponsive and the healthcheck fail, then both
    must recover after it is continued."""
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "setup-matrix.yml").read_text(encoding="utf-8"))
    steps = [s for s in wf["jobs"]["scenarios"]["steps"] if "frozen SFTP half" in s.get("name", "")]
    assert len(steps) == 1
    run = steps[0]["run"]
    for needed in ("sig -STOP", "sig -CONT", '--user "$uid"', "= unresponsive", "= listening",
                   "python -B -m app.core.healthcheck", "app.sftp.sftp_server"):
        assert needed in run, needed
    # Frozen, then judged, then thawed -- in that order.
    judged = run.index("= unresponsive")
    thawed = run.index("sig -CONT", judged)
    assert run.index("sig -STOP") < judged < thawed
    assert "trap - EXIT" in run[thawed:]              # the thaw is the real one, not the trap's
