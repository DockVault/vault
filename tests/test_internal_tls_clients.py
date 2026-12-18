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
import ssl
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


def test_a_process_a_test_starts_on_the_host_runs_without_it_whatever_the_checkout_s_env_says(tmp_path):
    """A test that starts the runtime in a process of its own (as the account-deletion tests do, against a database of
    their own) reads cwd/.env; the .env of a stack set up with encryption on must not make it demand the authority the
    stack's containers hold."""
    import subprocess
    import sys
    (tmp_path / ".env").write_text("INTERNAL_TLS=on\n", encoding="utf-8")
    code = (
        "import os, sys\n"
        "sys.path[:0] = [%r, %r]\n"
        "for key in [k for k in os.environ if k.startswith('INTERNAL_TLS')]: del os.environ[key]\n"
        "from _bare_api_env import set_bare_api_env\n"
        "set_bare_api_env()\n"
        "from app.core.config import initialize_runtime, settings\n"
        "initialize_runtime(interactive=False)\n"
        "print('INTERNAL_TLS', settings.internal_tls)\n" % (str(ROOT), str(ROOT / "tests")))
    done = subprocess.run([sys.executable, "-c", code], cwd=str(tmp_path), capture_output=True, text=True,
                          timeout=120, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout.strip().splitlines()[-1] == "INTERNAL_TLS False", done.stdout[-500:]


@pytest.mark.parametrize("value", ["y", "t", "n", "f", "enabled", " on", "on ", "\toff", "  "])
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
    assert args["ssl_min_protocol_version"] == "TLSv1.2"
    assert "lock_timeout" in args["options"]


def _real_connect_parameters(monkeypatch, url):
    """What the pinned SQLAlchemy hands psycopg2 for a connection of the engine initialize_consumers builds over
    ``url``: the engine is made as the vault makes it, and its first connection stops at the driver's call (the
    do_connect event), before any network."""
    from sqlalchemy import event
    for name in ("_engine", "_session_factory", "_redis_client"):
        monkeypatch.setattr(database, name, None)
    monkeypatch.setattr(database.settings, "database_url", url)
    monkeypatch.setattr(database, "runtime_is_initialized", lambda: True)
    database.initialize_consumers()
    engine = database._engine
    seen = {}

    class Stop(Exception):
        pass

    @event.listens_for(engine, "do_connect")
    def capture(dialect, record, cargs, cparams):
        seen.update(cparams)
        raise Stop()

    with pytest.raises(Exception):
        engine.connect()
    engine.dispose()
    return seen


def test_on_the_pinned_sqlalchemy_the_connect_arguments_win_over_the_url(monkeypatch, tls_on):
    # A DATABASE_URL that says sslmode=disable (or require, which checks nothing) does not get its way: the parameters
    # the driver is given are verify-full with the authority.
    for said in ("disable", "require", "prefer"):
        params = _real_connect_parameters(monkeypatch, "postgresql://u:p@vault-db:5432/x?sslmode=%s&sslrootcert=/x" %
                                          said)
        assert params["sslmode"] == "verify-full", said
        assert params["sslrootcert"] == tls_on, said
        assert params["ssl_min_protocol_version"] == "TLSv1.2", said
        assert params["host"] == "vault-db"


def test_on_the_pinned_sqlalchemy_the_url_says_with_it_off(monkeypatch):
    monkeypatch.setattr(database.settings, "internal_tls", False)
    params = _real_connect_parameters(monkeypatch, "postgresql://u:p@vault-db:5432/x?sslmode=disable")
    assert params["sslmode"] == "disable" and "sslrootcert" not in params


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
    assert options["ssl_min_version"] == ssl.TLSVersion.TLSv1_2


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
    assert shared.connection_pool.connection_kwargs["ssl_min_version"] == ssl.TLSVersion.TLSv1_2
    monkeypatch.setattr(database, "_redis_client", shared)
    monkeypatch.setattr(database, "_engine", object())
    feed = database.live_feed_redis()
    assert feed.connection_pool.connection_kwargs["ssl_ca_certs"] == tls_on
    assert feed.connection_pool.connection_kwargs["ssl_check_hostname"] is True
    assert feed.connection_pool.connection_kwargs["ssl_min_version"] == ssl.TLSVersion.TLSv1_2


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


_TLS_SOURCES = ("cache_tls_args", "_cache_settings")
_CLIENT_CALLS = ("Redis", "StrictRedis", "RedisCluster", "Sentinel", "ConnectionPool")


def _shipped_python():
    """Every Python file the image carries and runs: the server, the SFTP server, the commands, the tools."""
    files = [ROOT / "run_combined.py", ROOT / "docker-entrypoint.py"]
    files += sorted((ROOT / "app").rglob("*.py")) + sorted((ROOT / "scripts").rglob("*.py"))
    return [path for path in files if path.is_file()]


def _is_tls_source(node):
    return isinstance(node, ast.Call) and (getattr(node.func, "id", None) or getattr(node.func, "attr", None)) in \
        _TLS_SOURCES


def _redis_clients(source, name):
    """(the Redis clients ``source`` constructs, what is wrong with them): each must take the TLS options, as
    **cache_tls_args() or **_cache_settings(), or as **options where options = _cache_settings() in the same function,
    and neither the call nor that dict may set an ssl option of its own. from_url is refused: a URL can say rediss://
    with ssl_cert_reqs=none."""
    tree = ast.parse(source)
    found, problems = [], []
    if "Redis" not in source and "from_url" not in source and "ConnectionPool" not in source:
        return found, problems
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        called = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if called == "from_url":
            if "redis" not in (ast.get_source_segment(source, func.value) or "").lower():
                continue
        elif called not in _CLIENT_CALLS:
            continue
        where = "%s:%d" % (name, node.lineno)
        found.append(where)
        scope = node
        while scope in parents and not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope = parents[scope]
        body = scope if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) else tree
        named = {target.id for n in ast.walk(body) if isinstance(n, ast.Assign) and _is_tls_source(n.value)
                 for target in n.targets if isinstance(target, ast.Name)}
        carried = any(kw.arg is None and (_is_tls_source(kw.value) or (isinstance(kw.value, ast.Name)
                                                                        and kw.value.id in named))
                      for kw in node.keywords)
        if called == "from_url" or not carried:
            problems.append("%s builds a Redis client without the TLS options" % where)
        for kw in node.keywords:
            if kw.arg and kw.arg.startswith("ssl"):
                problems.append("%s sets %s itself" % (where, kw.arg))
        for n in ast.walk(body):
            target = None
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("update", "pop",
                                                                                                 "setdefault"):
                keys = [kw.arg for kw in n.keywords] + [getattr(arg, "value", None) for arg in n.args]
                if any(key is None or str(key).startswith("ssl") for key in keys):
                    target = n.func.value
            elif isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del)):
                target = n.value
            if isinstance(target, ast.Name) and target.id in named:
                problems.append("%s changes the TLS options of %s on line %d" % (where, target.id, n.lineno))
    return found, problems


def test_every_redis_client_the_image_runs_takes_the_tls_options():
    # A new client that forgets them would connect in plain text to a cache that serves only TLS (and so fail), or,
    # pointed at a plain-text port, skip verification; one that sets an ssl option of its own could turn the check
    # off. The server, the SFTP server (its listener for ended sessions), the commands and the tools are all read.
    found, problems = [], []
    for path in _shipped_python():
        source = path.read_text(encoding="utf-8")
        if "redis" not in source.lower():
            continue
        more, wrong = _redis_clients(source, os.path.relpath(path, ROOT).replace(os.sep, "/"))
        found += more
        problems += wrong
    assert problems == []
    assert any(where.startswith("app/sftp/sftp_server.py:") for where in found), found
    assert sum(where.startswith("app/core/database.py:") for where in found) >= 3, found


_PROBE_CALL = "            **cache_tls_args(),\n        )\n    _redis_probe_client.ping()"
_FEED_OPTIONS = "    options = _cache_settings()\n"
_SHARED_CALL = "            cache = redis.Redis(**_cache_settings())\n"


@pytest.mark.parametrize("old, new, said", [
    (_PROBE_CALL, "        )\n    _redis_probe_client.ping()", "without the TLS options"),
    (_PROBE_CALL, "            ssl_cert_reqs=\"none\",\n" + _PROBE_CALL, "sets ssl_cert_reqs itself"),
    (_FEED_OPTIONS, _FEED_OPTIONS + "    options.update(ssl_check_hostname=False)\n", "changes the TLS options"),
    (_FEED_OPTIONS, _FEED_OPTIONS + "    options[\"ssl\"] = False\n", "changes the TLS options"),
    (_FEED_OPTIONS, _FEED_OPTIONS + "    options.pop(\"ssl_ca_certs\")\n", "changes the TLS options"),
    (_FEED_OPTIONS, "    options = dict(host=settings.redis_host)\n", "without the TLS options"),
    (_SHARED_CALL, "            cache = redis.Redis.from_url(settings.redis_url)\n", "without the TLS options"),
])
def test_the_scan_rejects_a_client_that_does_not_verify(old, new, said):
    source = (ROOT / "app" / "core" / "database.py").read_text(encoding="utf-8")
    assert source.count(old) == 1
    assert _redis_clients(source, "app/core/database.py")[1] == []
    problems = _redis_clients(source.replace(old, new), "app/core/database.py")[1]
    assert any(said in problem for problem in problems), problems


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
    from app.core import config

    def initialize_runtime(**kw):
        # As the runtime does: the settings read from the environment, put into the shared object in place.
        assert kw == {"interactive": False}
        monkeypatch.setattr(config.settings, "internal_tls", True)

    monkeypatch.setattr(config.settings, "internal_tls", False)
    monkeypatch.setattr(config, "initialize_runtime", initialize_runtime)
    monkeypatch.setattr(database, "_require_engine", lambda: types.SimpleNamespace(connect=Connection))
    monkeypatch.setattr(database, "redis_client", types.SimpleNamespace(ping=lambda: True))
    assert internal_tls.main(["probe"]) == 0
    answer = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert answer["database"] == {"ok": True, "ssl": True, "version": "TLSv1.3"} and answer["cache"] == {"ok": True}
    # What the running vault has, not the import-time default.
    assert answer["internal_tls"] is True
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
