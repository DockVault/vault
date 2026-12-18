"""With INTERNAL_TLS on, every connection the vault opens to its database and its cache verifies the server, offline.

The database: one engine (app/core/database.py), whose connect arguments carry sslmode=verify-full and the
authority, and win over the same parameters in DATABASE_URL. The cache: every Redis client (the shared one, the
rate limiter's probe, the live updates' subscription, the SFTP server's listener for ended sessions) carries TLS
with the certificate and the name checked. Off, nothing is added. A start with it on and no readable authority is
refused. test_internal_tls_live.py proves the same on a running stack.
"""
import ast
import json
import os
import pathlib
import types

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import database  # noqa: E402
from app.core.config import RuntimeBootstrapError, Settings  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = pathlib.Path(__file__).resolve().parents[1]
CA_PEM = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"


@pytest.fixture
def tls_on(monkeypatch, tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_bytes(CA_PEM)
    monkeypatch.setattr(database.settings, "internal_tls", True)
    monkeypatch.setattr(database.settings, "internal_tls_ca_file", str(ca))
    return str(ca)


def _engine_args(monkeypatch):
    seen = {}

    def fake_create_engine(url, **kwargs):
        seen.update(kwargs)
        raise RuntimeError("stop here")

    monkeypatch.setattr(database, "create_engine", fake_create_engine)
    monkeypatch.setattr(database, "_engine", None)
    monkeypatch.setattr(database.settings, "database_url", "postgresql://u:p@vault-db:5432/x?sslmode=disable")
    monkeypatch.setattr(database, "runtime_is_initialized", lambda: True)
    with pytest.raises(Exception):
        database.initialize_consumers()
    return seen["connect_args"]


def test_the_setting_is_off_without_a_line_and_reads_on(monkeypatch):
    monkeypatch.delenv("INTERNAL_TLS", raising=False)
    monkeypatch.delenv("INTERNAL_TLS_CA_FILE", raising=False)
    s = Settings()
    assert s.internal_tls is False and s.internal_tls_ca_file == "/app/tls/ca.pem"
    for value in ("on", "true", "1", "yes"):
        monkeypatch.setenv("INTERNAL_TLS", value)
        assert Settings().internal_tls is True
    for value in ("off", "OFF", "false", "0", "no", ""):
        monkeypatch.setenv("INTERNAL_TLS", value)
        assert Settings().internal_tls is False, value


@pytest.mark.parametrize("value", ["y", "t", "n", "f", "enabled"])
def test_a_word_the_compose_files_read_otherwise_is_refused(monkeypatch, value):
    # The compose files read on, true, 1 and yes as on, and anything else as off: y or t would start the database and
    # the cache in plain text and the vault expecting TLS (n or f the other way round, for a custom compose file).
    import pydantic
    monkeypatch.setenv("INTERNAL_TLS", value)
    with pytest.raises(pydantic.ValidationError):
        Settings()


def test_the_database_connection_verifies_the_server_with_it_on(monkeypatch, tls_on):
    args = _engine_args(monkeypatch)
    # The connect arguments win over the URL's sslmode=disable (SQLAlchemy updates the URL's with them).
    assert args["sslmode"] == "verify-full"
    assert args["sslrootcert"] == tls_on
    assert "lock_timeout" in args["options"]


def test_the_database_connection_adds_nothing_with_it_off(monkeypatch):
    monkeypatch.setattr(database.settings, "internal_tls", False)
    args = _engine_args(monkeypatch)
    assert "sslmode" not in args and "sslrootcert" not in args


def test_the_cache_clients_verify_the_server_with_it_on(tls_on):
    options = database._cache_settings()
    assert options["ssl"] is True
    assert options["ssl_ca_certs"] == tls_on
    assert options["ssl_cert_reqs"] == "required"
    assert options["ssl_check_hostname"] is True


def test_the_cache_clients_add_nothing_with_it_off(monkeypatch):
    monkeypatch.setattr(database.settings, "internal_tls", False)
    options = database._cache_settings()
    assert not any(key.startswith("ssl") for key in options)


def test_the_redis_clients_built_with_it_on_carry_tls(monkeypatch, tls_on):
    # The real constructors: the shared client and the live updates' asyncio client keep the options in their pool.
    import redis.connection
    shared = __import__("redis").Redis(**database._cache_settings())
    assert shared.connection_pool.connection_class is redis.connection.SSLConnection
    assert shared.connection_pool.connection_kwargs["ssl_ca_certs"] == tls_on
    assert shared.connection_pool.connection_kwargs["ssl_check_hostname"] is True
    monkeypatch.setattr(database, "_redis_client", shared)
    monkeypatch.setattr(database, "_engine", object())
    feed = database.live_feed_redis()
    assert feed.connection_pool.connection_kwargs["ssl_ca_certs"] == tls_on
    assert feed.connection_pool.connection_kwargs["ssl_check_hostname"] is True


def test_the_probe_client_carries_tls(monkeypatch, tls_on):
    monkeypatch.setattr(database, "_redis_probe_client", None)
    monkeypatch.setattr(database, "_engine", object())
    pinged = []
    import redis
    monkeypatch.setattr(redis.Redis, "ping", lambda self: pinged.append(self))
    database.redis_probe_ping(0.5)
    kwargs = pinged[0].connection_pool.connection_kwargs
    assert kwargs["ssl_ca_certs"] == tls_on and kwargs["ssl_check_hostname"] is True
    monkeypatch.setattr(database, "_redis_probe_client", None)


@pytest.mark.parametrize("content", [None, b"", b"not a certificate"])
def test_a_start_with_it_on_and_no_readable_authority_is_refused(monkeypatch, tmp_path, content):
    path = tmp_path / "ca.pem"
    if content is not None:
        path.write_bytes(content)
    monkeypatch.setattr(database.settings, "internal_tls", True)
    monkeypatch.setattr(database.settings, "internal_tls_ca_file", str(path))
    made = []
    monkeypatch.setattr(database, "create_engine", lambda *a, **k: made.append(1))
    monkeypatch.setattr(database, "_engine", None)
    monkeypatch.setattr(database.settings, "database_url", "postgresql://u:p@vault-db:5432/x")
    monkeypatch.setattr(database, "runtime_is_initialized", lambda: True)
    with pytest.raises(RuntimeBootstrapError) as raised:
        database.initialize_consumers()
    assert raised.value.code == "internal-tls-authority-missing"
    assert str(path) in raised.value.safe_message
    assert made == [], "no client is made before the authority is there"


def _redis_constructions():
    """Every call in app/ that constructs a Redis client: (file, line, the call's source)."""
    found = []
    for path in (ROOT / "app").rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        if "Redis(" not in source:
            continue
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                if name in ("Redis", "StrictRedis"):
                    found.append((os.path.relpath(path, ROOT), node.lineno, ast.get_source_segment(source, node)))
    return found


def test_every_redis_client_in_the_app_takes_the_tls_options():
    # A new client that forgets them would connect in plain text to a cache that serves only TLS (and so fail), or,
    # pointed at a plain-text port, skip verification: each construction takes cache_tls_args, directly or through
    # _cache_settings.
    found = _redis_constructions()
    assert len(found) >= 4, found
    for path, line, call in found:
        assert "cache_tls_args()" in call or "_cache_settings()" in call or call.endswith("(**options)"), \
            "%s:%d builds a Redis client without the TLS options" % (path, line)
    # live_feed_redis passes **options, which it takes from _cache_settings.
    src = (ROOT / "app" / "core" / "database.py").read_text(encoding="utf-8")
    body = src[src.index("def live_feed_redis"):src.index("def SessionLocal")]
    assert "options = _cache_settings()" in body


def test_the_probe_says_what_the_vault_reaches_and_never_an_error_s_text(monkeypatch, capsys):
    # dockvault.py runs it inside the vault after turning encryption on: the vault's own settings and clients, the
    # database's own word on whether that connection is encrypted, and a ping of the cache.
    from app.core import internal_tls
    seen = []

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, statement):
            seen.append(str(statement))
            return types.SimpleNamespace(first=lambda: row)

    row = (True, "TLSv1.3")
    monkeypatch.setattr(database, "_require_engine", lambda: types.SimpleNamespace(connect=Connection))
    monkeypatch.setattr(database, "redis_client", types.SimpleNamespace(ping=lambda: True))
    assert internal_tls.main(["probe"]) == 0
    answer = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert answer["database"] == {"ok": True, "ssl": True, "version": "TLSv1.3"} and answer["cache"] == {"ok": True}
    assert "pg_stat_ssl" in seen[0] and "pg_backend_pid()" in seen[0]
    row = (False, None)
    assert internal_tls.main(["probe"]) == 0
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["database"] == {
        "ok": True, "ssl": False, "version": None}

    def fails():
        raise RuntimeError("password=not-for-the-log host=vault-db")
    monkeypatch.setattr(database, "_require_engine", fails)
    monkeypatch.setattr(database, "redis_client", types.SimpleNamespace(ping=fails))
    assert internal_tls.main(["probe"]) == 1
    out = capsys.readouterr().out
    answer = json.loads(out.strip().splitlines()[-1])
    assert "not-for-the-log" not in out and "vault-db" not in out
    assert answer["database"] == {"ok": False, "ssl": False, "error": "RuntimeError"}
    assert answer["cache"] == {"ok": False, "error": "RuntimeError"}
