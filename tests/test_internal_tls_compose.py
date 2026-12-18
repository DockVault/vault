"""The compose files' side of encrypted database and cache connections (docs/design/database-and-cache-encryption.md),
read from the files: what each container is given of tls/, the switch every service reads (a missing line is off),
what the database and the cache start with when it is on, and that the cache's password is on no command line.
test_internal_tls_live.py starts them and checks what they accept.
"""
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
FILES = {"deploy/docker-compose.yml": ("vault-api", "vault-sftp"),
         "deploy/docker-compose.secure.yml": ("vault", "vault-api", "vault-sftp")}
SWITCH = 'case "$$(printf %s "$${INTERNAL_TLS:-off}" | tr \'A-Z\' \'a-z\')" in'
ON_WORDS = "on|true|1|yes)"


def _services(path):
    return yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))["services"]


def _script(service):
    assert service["entrypoint"] == ["/bin/sh", "-c"]
    command = service["command"]
    assert isinstance(command, list) and len(command) == 1
    return command[0]


def _branches(script):
    """(the script, what it does with the switch on, what it does with it off)."""
    assert script.count(SWITCH) == 1 and script.count(ON_WORDS) == 1
    after = script.split(ON_WORDS, 1)[1]
    on, rest = after.split(";;", 1)
    off = rest.split("esac", 1)[0]
    return on, off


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


@pytest.mark.parametrize("path", sorted(FILES))
def test_the_database_serves_tls_only_with_it_on_and_starts_as_before_with_it_off(path):
    db = _services(path)["vault-db"]
    script = _script(db)
    on, off = _branches(script)
    assert "set -- postgres -c idle_in_transaction_session_timeout=600000" in script
    assert off.strip() == ""
    assert script.rstrip().endswith('exec docker-entrypoint.sh "$$@"')
    for needed in ("-c ssl=on", "-c ssl_min_protocol_version=TLSv1.3", '-c "hba_file=$$d/pg_hba.conf"',
                   "'hostnossl all all all reject'", "'hostssl all all all scram-sha-256'",
                   'chmod 600 "$$d/server-key.pem"', "chown -R postgres:postgres"):
        assert needed in on, needed
    # Trust stays on the container's own socket only; the network gives the password, over TLS.
    assert "'local all all trust'" in on and "host all all" not in on
    # A missing certificate stops the start, with what to run.
    assert "exit 1" in on and "dockvault.py tls renew" in on
    assert "/run/postgresql-tls:size=1m" in db["tmpfs"]


@pytest.mark.parametrize("path", sorted(FILES))
def test_the_cache_serves_tls_only_with_a_password_with_it_on(path):
    redis = _services(path)["vault-redis"]
    script = _script(redis)
    on, off = _branches(script)
    for needed in ("'port 0'", "'tls-port 6379'", "'tls-protocols \"TLSv1.3\"'", "'tls-auth-clients no'",
                   "'tls-cert-file /run/redis/tls/server.pem'", "'tls-ca-cert-file /run/redis/tls/ca.pem'"):
        assert needed in on, needed
    # On without a password is refused: TLS would hide the traffic from an open cache.
    assert on.index("REDIS_PASSWORD is empty") < on.index("'port 0'")
    assert "'port 6379'" in off and "tls" not in off
    assert script.rstrip().endswith('exec docker-entrypoint.sh redis-server "$$conf"')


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
def test_the_health_check_goes_over_tls_and_redis_cli_inside_works_either_way(path):
    redis = _services(path)["vault-redis"]
    on, off = _branches(_script(redis))
    assert "check='--tls --cacert /run/redis/tls/ca.pem -h localhost -p 6379'" in on
    assert "check='-h 127.0.0.1 -p 6379'" in off
    # `docker exec vault-redis redis-cli ...` finds the socket shim first.
    assert redis["environment"]["PATH"].startswith("/run/redis-tools:")
    assert "unixsocketperm 700" in _script(redis)
    assert "/run/redis-tools:exec,size=1m" in redis["tmpfs"] and "/run/redis:size=1m" in redis["tmpfs"]
