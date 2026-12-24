"""The compose files' side of encrypted database and cache connections (docs/design/database-and-cache-encryption.md),
read as Docker Compose reads them (YAML, with $$ for $): what each container is given of tls/, the switch every service
reads (a missing line is off), and that the cache's password is on no command line. The database's and the cache's
start scripts are run here with a POSIX shell, over a folder that stands in for theirs and with stand-ins for chown and
for the image's own entrypoint: what they start the server with, and what they write, with it on and off.
test_internal_tls_live.py starts the real containers and checks what they accept.
"""
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
FILES = {"deploy/docker-compose.yml": ("vault-api", "vault-sftp"),
         "deploy/docker-compose.secure.yml": ("vault", "vault-api", "vault-sftp")}


def _services(path):
    return yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))["services"]


def _script(service):
    assert service["entrypoint"] == ["/bin/sh", "-c"]
    command = service["command"]
    assert isinstance(command, list) and len(command) == 1
    return command[0]


@pytest.mark.parametrize("path", sorted(FILES))
def test_each_container_sees_only_its_own_part_of_tls_and_only_read_only(path):
    services = _services(path)
    for name, service in services.items():
        mounted = [v for v in service.get("volumes") or [] if isinstance(v, str) and v.startswith("../tls")]
        expected = {"vault-db": ["../tls/db:/tls:ro"], "vault-redis": ["../tls/redis:/tls:ro"]}.get(
            name, ["../tls/ca:/app/tls:ro"] if name in FILES[path] else [])
        # tls/ itself (the authority's key) is mounted nowhere; the vault sees the authority's certificate only.
        assert mounted == expected, name


@pytest.mark.parametrize("path", sorted(FILES))
def test_every_service_reads_the_same_switch_and_a_missing_line_is_off(path):
    services = _services(path)
    for name in ("vault-db", "vault-redis") + FILES[path]:
        assert services[name]["environment"]["INTERNAL_TLS"] == "${INTERNAL_TLS:-off}", name


_POSIX = pytest.mark.skipif(os.name == "nt" or shutil.which("sh") is None, reason="runs the scripts with sh")
CERTS = {"server.pem": "CERT\n", "server-key.pem": "KEY\n", "ca.pem": "CA\n"}


def _run(tmp_path, service, environment, certs=CERTS):
    """Run ``service``'s start script as its container would (sh -c, after Compose turns $$ into $), with /tls, /run/...
    moved under ``tmp_path``, chown a no-op, and the image's entrypoint replaced by one that writes the arguments it is
    given. (the exit status, stderr, the arguments or None, the folder that stands in for /run)."""
    tls, run, tools = tmp_path / "tls", tmp_path / "run", tmp_path / "bin"
    for folder in (tls, run / "postgresql-tls", run / "redis-tools", tools):
        folder.mkdir(parents=True, exist_ok=True)
    for name, text in certs.items():
        (tls / name).write_text(text, encoding="utf-8")
    args = tmp_path / "args"
    stubs = {"docker-entrypoint.sh": '#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done > "$ARGS_OUT"\n',
             "chown": "#!/bin/sh\nexit 0\n"}
    for name, text in stubs.items():
        (tools / name).write_text(text, encoding="utf-8")
        (tools / name).chmod(0o755)
    script = _script(service).replace("$$", "$")
    for old, new in (("/run/postgresql-tls", "@P@"), ("/run/redis-tools", "@T@"), ("/run/redis", "@R@"),
                     (' /tls/', ' @S@/'), ('"/tls/', '"@S@/')):
        script = script.replace(old, new)
    for token, path in (("@P@", run / "postgresql-tls"), ("@T@", run / "redis-tools"), ("@R@", run / "redis"),
                        ("@S@", tls)):
        script = script.replace(token, str(path))
    for left in (' /tls/', '"/tls/', ' /run/', '"/run/', '=/run/'):
        assert left not in script, left
    env = {"PATH": "%s:%s" % (tools, os.environ.get("PATH", "/usr/bin:/bin")), "ARGS_OUT": str(args)}
    env.update(environment)
    r = subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True, timeout=60)
    said = args.read_text(encoding="utf-8").splitlines() if args.exists() else None
    return r.returncode, r.stderr, said, run


# What the database is started with, whatever INTERNAL_TLS says. The last two keep the values of a statement that failed
# out of its container's log: the statement itself, and the line that names the value that broke a rule.
AS_ALWAYS = ["postgres", "-c", "idle_in_transaction_session_timeout=600000",
             "-c", "log_min_error_statement=panic", "-c", "log_error_verbosity=terse"]


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@_POSIX
@pytest.mark.parametrize("path", sorted(FILES))
@pytest.mark.parametrize("word", ["on", "ON", "true", "1", "yes"])
def test_the_database_serves_tls_only_with_it_on(tmp_path, path, word):
    code, err, said, run = _run(tmp_path, _services(path)["vault-db"], {"INTERNAL_TLS": word})
    assert code == 0, err
    d = run / "postgresql-tls"
    assert said == [*AS_ALWAYS, "-c", "ssl=on",
                    "-c", "ssl_cert_file=%s/server.pem" % d, "-c", "ssl_key_file=%s/server-key.pem" % d,
                    "-c", "ssl_min_protocol_version=TLSv1.3", "-c", "hba_file=%s/pg_hba.conf" % d]
    # Its own rules: its local socket as before (the health check uses it), and every network connection over TLS
    # with a password; a plain-text one is refused.
    assert (d / "pg_hba.conf").read_text(encoding="utf-8") == (
        "local all all trust\nhostnossl all all all reject\nhostssl all all all scram-sha-256\n")
    assert (d / "server-key.pem").read_text(encoding="utf-8") == "KEY\n"
    assert _mode(d) == 0o700 and _mode(d / "server-key.pem") == 0o600 and _mode(d / "server.pem") == 0o644


@_POSIX
@pytest.mark.parametrize("path", sorted(FILES))
@pytest.mark.parametrize("word", [None, "off", "", "no", "y", "enabled"])
def test_the_database_starts_as_before_with_it_off(tmp_path, path, word):
    code, err, said, run = _run(tmp_path, _services(path)["vault-db"], {} if word is None else {"INTERNAL_TLS": word},
                                certs={})
    assert code == 0, err
    assert said == AS_ALWAYS
    assert list((run / "postgresql-tls").iterdir()) == []


@_POSIX
@pytest.mark.parametrize("path", sorted(FILES))
@pytest.mark.parametrize("missing", ["server.pem", "server-key.pem"])
def test_the_database_does_not_start_with_it_on_and_a_certificate_missing(tmp_path, path, missing):
    certs = {name: text for name, text in CERTS.items() if name != missing}
    code, err, said, run = _run(tmp_path, _services(path)["vault-db"], {"INTERNAL_TLS": "on"}, certs=certs)
    assert code == 1 and said is None
    # Stopped by its own check, saying what to run, before anything else fails.
    assert err.strip().splitlines() == [
        "INTERNAL_TLS is on, and tls/db/%s is missing or unreadable beside .env: run python3 dockvault.py tls renew"
        % missing]


@_POSIX
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads a file whatever its mode")
@pytest.mark.parametrize("path", sorted(FILES))
@pytest.mark.parametrize("service, folder", [("vault-db", "db"), ("vault-redis", "redis")])
def test_a_certificate_that_cannot_be_read_stops_the_start_with_what_to_run(tmp_path, path, service, folder):
    # As where SELinux refuses the file to the container: there, but not readable.
    tls = tmp_path / "tls"
    tls.mkdir()
    (tls / "server-key.pem").write_text(CERTS["server-key.pem"], encoding="utf-8")
    (tls / "server-key.pem").chmod(0)
    certs = {name: text for name, text in CERTS.items() if name != "server-key.pem"}
    try:
        code, err, said, run = _run(tmp_path, _services(path)[service],
                                    {"INTERNAL_TLS": "on", "REDIS_PASSWORD": "x"}, certs=certs)
    finally:
        (tls / "server-key.pem").chmod(0o600)
    assert code == 1 and said is None
    assert err.strip().splitlines() == [
        "INTERNAL_TLS is on, and tls/%s/server-key.pem is missing or unreadable beside .env: run python3 dockvault.py "
        "tls renew" % folder]


@pytest.mark.parametrize("path", sorted(FILES))
def test_the_database_keeps_its_scratch_copies_in_memory(path):
    assert "/run/postgresql-tls:size=1m" in _services(path)["vault-db"]["tmpfs"]


PASSWORD = 'pa"ss\\word with spaces'


@_POSIX
@pytest.mark.parametrize("path", sorted(FILES))
def test_the_cache_serves_tls_only_with_a_password_with_it_on(tmp_path, path):
    code, err, said, run = _run(tmp_path, _services(path)["vault-redis"],
                                {"INTERNAL_TLS": "on", "REDIS_PASSWORD": PASSWORD})
    assert code == 0, err
    r = run / "redis"
    conf = r / "conf" / "redis.conf"
    assert said == ["redis-server", str(conf)]
    assert conf.read_text(encoding="utf-8").splitlines() == [
        "port 0", "tls-port 6379", "tls-cert-file %s/tls/server.pem" % r, "tls-key-file %s/tls/server-key.pem" % r,
        "tls-ca-cert-file %s/tls/ca.pem" % r, "tls-auth-clients no", 'tls-protocols "TLSv1.3"',
        "unixsocket %s/sock/redis.sock" % r, "unixsocketperm 700", 'requirepass "pa\\"ss\\\\word with spaces"']
    assert _mode(conf) == 0o600 and _mode(r) == 0o700
    assert sorted(p.name for p in (r / "tls").iterdir()) == ["ca.pem", "server-key.pem", "server.pem"]
    # The health check goes over TLS to the name in the certificate; the tools carry the variable's name only.
    health = (run / "redis-tools" / "health").read_text(encoding="utf-8")
    assert "redis-cli --tls --cacert %s/tls/ca.pem -h localhost -p 6379 ping" % r in health
    shim = (run / "redis-tools" / "redis-cli").read_text(encoding="utf-8")
    assert "-s %s/sock/redis.sock" % r in shim
    for text in (health, shim, " ".join(said)):
        assert "word with spaces" not in text


@_POSIX
@pytest.mark.parametrize("path", sorted(FILES))
def test_the_cache_does_not_start_with_it_on_and_no_password(tmp_path, path):
    for environment in ({"INTERNAL_TLS": "on"}, {"INTERNAL_TLS": "on", "REDIS_PASSWORD": ""}):
        code, err, said, run = _run(tmp_path, _services(path)["vault-redis"], environment)
        assert code == 1 and said is None and len(err.strip().splitlines()) == 1 and "REDIS_PASSWORD is empty" in err
    code, err, said, run = _run(tmp_path / "again", _services(path)["vault-redis"],
                                {"INTERNAL_TLS": "on", "REDIS_PASSWORD": "x"}, certs={"server.pem": "C\n"})
    assert code == 1 and said is None and err.strip().splitlines() == [
        "INTERNAL_TLS is on, and tls/redis/server-key.pem is missing or unreadable beside .env: run python3 "
        "dockvault.py tls renew"]


@_POSIX
@pytest.mark.parametrize("path", sorted(FILES))
@pytest.mark.parametrize("password", ["", "x"])
def test_the_cache_starts_as_before_with_it_off(tmp_path, path, password):
    code, err, said, run = _run(tmp_path, _services(path)["vault-redis"], {"REDIS_PASSWORD": password}, certs={})
    assert code == 0, err
    r = run / "redis"
    lines = (r / "conf" / "redis.conf").read_text(encoding="utf-8").splitlines()
    assert lines == ["port 6379", "unixsocket %s/sock/redis.sock" % r, "unixsocketperm 700"] + (
        ['requirepass "x"'] if password else [])
    health = (run / "redis-tools" / "health").read_text(encoding="utf-8")
    assert "redis-cli -h 127.0.0.1 -p 6379 ping" in health


@pytest.mark.parametrize("path", sorted(FILES))
def test_the_cache_password_is_on_no_command_line(path):
    redis = _services(path)["vault-redis"]
    script = _script(redis)
    assert "--requirepass" not in script and "-a " not in script
    assert "requirepass" in script and "umask 077" in script
    # The shims carry the variable's name, never its value (single-quoted when written).
    assert "'if [ -n \"$${REDIS_PASSWORD:-}\" ]; then export REDISCLI_AUTH=\"$$REDIS_PASSWORD\"; fi'" in script
    assert redis["healthcheck"]["test"] == ["CMD", "/bin/sh", "/run/redis-tools/health"]


@pytest.mark.parametrize("path", sorted(FILES))
def test_redis_cli_inside_finds_the_socket_shim_first(path):
    redis = _services(path)["vault-redis"]
    # `docker exec vault-redis redis-cli ...` finds the socket shim first.
    assert redis["environment"]["PATH"].startswith("/run/redis-tools:")
    assert "/run/redis-tools:exec,size=1m" in redis["tmpfs"] and "/run/redis:size=1m" in redis["tmpfs"]
