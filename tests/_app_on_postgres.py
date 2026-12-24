"""The whole application on a real PostgreSQL in a throwaway container (docker), for tests that send it requests on one
event loop as the web server does: the vault's own engine and pool (app/core/database.py initialize_consumers), each
request's person taken as given (the X-Test-As header names them). Holds no tests.

A shared test host may ask for its own container prefix (HYBRID_KEYS_PG_PREFIX), so that its runs are told apart."""
import asyncio
import json
import os
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from contextlib import contextmanager
from datetime import datetime

import pytest
from sqlalchemy import create_engine, text

from _given_session import give
from _throwaway_pg import reclaim_stale

NOW = datetime(2026, 12, 20, 12, 0, 0)


@contextmanager
def postgres(purpose: str, memory: str = None):
    """A throwaway PostgreSQL with every table of the model: its URL. Removed on the way out."""
    from app.core import models as m
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    name = os.environ.get("HYBRID_KEYS_PG_PREFIX", "dvhx-pg-hybridkeys") + f"-{purpose}-" + secrets.token_hex(4)
    password = secrets.token_hex(16)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(name)
    limit = ["--memory", memory] if memory else []
    up = subprocess.run(["docker", "run", "-d", "--name", name, *limit, "-e", "POSTGRES_PASSWORD=" + password,
                         "-e", "POSTGRES_DB=app", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{password}@127.0.0.1:{port}/app"
    try:
        last = None
        for _ in range(60):
            probe = create_engine(url)
            try:
                with probe.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as error:  # noqa: BLE001 -- not up yet
                last = error
                time.sleep(1)
            finally:
                probe.dispose()
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        made = create_engine(url)
        try:
            m.Base.metadata.create_all(made)
            # The legal hold's kept tables and their triggers, as the start builds them after the model's tables.
            from app.core import kept_chats, kept_tables
            with made.begin() as c:
                kept_tables.install(c)
                kept_chats.install(c)
        finally:
            made.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", name], capture_output=True, text=True)


def serve(monkeypatch, url):
    """The engine and pool the web server makes, pointed at ``url``, and the application ready to answer there; the
    build is 0.41.0. Returns the engine; the caller disposes of it."""
    from app.api import api_server as api
    from app.core import (audit_privacy, data_requirements, database, endpoint_permissions, hash_slots,
                          one_at_a_time, rate_limiter, recording_marker, settings_registry)
    from app.core import rollback_markers as rbm
    monkeypatch.setattr(database, "_engine", None)
    monkeypatch.setattr(database, "_session_factory", None)
    monkeypatch.setattr(database, "_redis_client", None)
    monkeypatch.setattr(database.settings, "database_url", url)
    monkeypatch.setattr(database.settings, "max_concurrent_transfers", 16)
    monkeypatch.setattr(database, "runtime_is_initialized", lambda: True)
    monkeypatch.setattr(hash_slots, "_server_loop", None)
    monkeypatch.setattr(settings_registry, "_cache", settings_registry._Cache())
    monkeypatch.setattr(audit_privacy, "_cache", audit_privacy._Cache())
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.41.0")
    monkeypatch.setattr(rbm, "_utcnow", lambda: NOW)
    # The application's limit on requests counts in Redis, which these tests have none of: it lets every one by.
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 1000, 0))
    # Which groups of routes a role may use is set up by the vault's start, which these tests do not run: every
    # person may use the routes they call, and the routes' own checks decide.
    monkeypatch.setattr(endpoint_permissions, "endpoint_permission_denial", lambda *a, **k: None)
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    database.initialize_consumers(carries_transfers=True)
    engine = database._engine
    one_at_a_time.mark_ready(data_requirements.running_version(), engine=engine)
    rbm.install()
    _as_given(monkeypatch)
    return engine


def _as_given(monkeypatch):
    """Each request's person is the one its X-Test-As header names, read in the request's own session."""
    from fastapi import Depends, Request

    from app.api import api_server as api
    from app.api import ecc_router, key_loss_routes
    from app.core import database
    from app.core import models as m

    def user_dep(request: Request, db=Depends(database.get_db)):
        user = db.get(m.User, uuid.UUID(request.headers["x-test-as"]))
        user._session_token = "the session of " + str(user.id)
        return user
    for module in {api, ecc_router, key_loss_routes}:
        monkeypatch.setitem(api.app.dependency_overrides, module.get_current_user, user_dep)
    monkeypatch.setitem(api.app.dependency_overrides, api.require_interactive_admin, user_dep)
    give(monkeypatch, api.app)


async def request(method, path, body=None, as_who=None, headers=()):
    """One request through the application on the running loop: (status, headers, answer, seconds)."""
    from app.api import api_server as api
    sent = []
    raw = b"" if body is None else json.dumps(body).encode()
    path, _, query = path.partition("?")
    who = [] if as_who is None else [(b"authorization", b"Bearer t"), (b"x-test-as", str(as_who).encode())]
    scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
             "query_string": query.encode(), "root_path": "", "client": ("192.0.2.10", 1234),
             "server": ("testserver", 80), "scheme": "https",
             "headers": [(b"host", b"testserver"), (b"content-type", b"application/json"),
                         (b"content-length", str(len(raw)).encode()), (b"x-requested-with", b"XMLHttpRequest"),
                         *who, *[(k.lower().encode(), v.encode()) for k, v in headers]]}

    given, answered = [], asyncio.Event()

    async def receive():
        # The body once; then the client stays until the whole answer is sent, and leaves.
        if not given:
            given.append(True)
            return {"type": "http.request", "body": raw, "more_body": False}
        await answered.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)
        if message["type"] == "http.response.body" and not message.get("more_body", False):
            answered.set()
    started = time.monotonic()
    await api.app(scope, receive, send)
    took = time.monotonic() - started
    start = next(x for x in sent if x["type"] == "http.response.start")
    answer_headers = {k.decode().lower(): v.decode() for k, v in start.get("headers", [])}
    data = b"".join(x.get("body", b"") for x in sent if x["type"] == "http.response.body")
    try:
        answer = json.loads(data) if data else None
    except ValueError:
        answer = data[:200]
    return start["status"], answer_headers, answer, took
