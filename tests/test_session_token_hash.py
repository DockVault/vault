"""Session tokens are stored as their SHA-256 hash at rest, and legacy rows are rehashed at boot.

A database read must not yield a usable session credential. Tokens are hashed before storage; the
plaintext lives only in the client's JWT, and verification hashes the presented token to match the
stored row. A one-time boot migration converts any pre-existing plaintext row to its hash WITHOUT
logging anyone out (the client still holds the plaintext).

The boot rehash is exercised end-to-end against a throwaway Postgres; the auth-flow invariants that
are too heavy to import (they pull the whole app / its credential validation) are pinned from source.
"""
from __future__ import annotations

import re
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]


def _read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


# --- the hashing model (pure) -------------------------------------------------------------------

def test_a_token_is_stored_as_its_hash_and_verified_by_hashing_the_presented_token():
    from app.core.session_hash_utils import hash_session_token, is_token_hashed
    from app.core.security import generate_session_token

    token = generate_session_token()
    at_rest = hash_session_token(token)
    assert at_rest != token, "the stored value must not be the plaintext token"
    assert is_token_hashed(at_rest) and not is_token_hashed(token)
    # verification: hash the presented token and compare to the stored value
    assert hash_session_token(token) == at_rest
    assert hash_session_token(token + "x") != at_rest


# --- the boot rehash (throwaway Postgres) -------------------------------------------------------

# Its own name each run: two lanes on one host (or two modules here that once shared a name) never remove
# each other's database; what an earlier run left is reclaimed (tests/_throwaway_pg.py).
from _throwaway_pg import reclaim_stale  # noqa: E402
_PG_NAME = "dvhx-pg-sesshash-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
_PG_DB = "sesshashdb"


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(scope="module")
def _pg_engine():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    port = _free_port()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(
        ["docker", "run", "-d", "--name", _PG_NAME,
         "-e", "POSTGRES_PASSWORD=" + _PG_PW, "-e", "POSTGRES_DB=" + _PG_DB,
         "-p", "%d:5432" % port, "postgres:15-alpine"],
        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    try:
        from sqlalchemy import create_engine, text
        from sqlalchemy.engine import URL
        from app.core.models import Base
        url = URL.create("postgresql+psycopg2", username="postgres", password=_PG_PW,
                         host="localhost", port=port, database=_PG_DB)
        engine, last_err = None, None
        for _ in range(45):
            try:
                candidate = create_engine(url)
                with candidate.connect() as conn:
                    conn.execute(text("SELECT 1"))
                engine = candidate
                break
            except Exception as exc:
                last_err = exc
                time.sleep(1)
        if engine is None:
            pytest.skip("throwaway postgres never accepted a real connection: %r" % last_err)
        Base.metadata.create_all(bind=engine)
        yield engine
        engine.dispose()
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.mark.docker
def test_boot_rehash_hashes_a_legacy_plaintext_token_without_logging_out(_pg_engine):
    from sqlalchemy.orm import sessionmaker
    from app.core.models import RoleEnum, User, ActiveSession
    from app.core.security import generate_session_token
    from app.core.session_hash_utils import hash_session_token, is_token_hashed
    from app.core.session_migrations import rehash_plaintext_session_tokens

    session = sessionmaker(bind=_pg_engine)()
    try:
        user = User(username="sess_" + secrets.token_hex(3),
                    email="sess_%s@example.co" % secrets.token_hex(3),
                    password_hash="x", role=RoleEnum.USER)
        session.add(user)
        session.flush()

        # A pre-upgrade session: the token is stored in PLAINTEXT.
        legacy_plaintext = generate_session_token()
        legacy = ActiveSession(session_token=legacy_plaintext, user_id=user.id, ip_address="10.0.0.1")
        # A session written after the upgrade already stores the hash.
        already_plaintext = generate_session_token()
        modern = ActiveSession(session_token=hash_session_token(already_plaintext),
                               user_id=user.id, ip_address="10.0.0.2")
        session.add_all([legacy, modern])
        session.commit()
        legacy_id, modern_id = legacy.id, modern.id
        modern_stored_before = modern.session_token

        # Boot migration.
        n = rehash_plaintext_session_tokens(session)
        session.commit()
        assert n == 1, "exactly the one plaintext row is rehashed"

        session.expire_all()
        legacy = session.get(ActiveSession, legacy_id)
        modern = session.get(ActiveSession, modern_id)
        # The legacy row now holds the hash of its old plaintext...
        assert legacy.session_token == hash_session_token(legacy_plaintext)
        assert is_token_hashed(legacy.session_token)
        # ...and the client that still holds the plaintext verifies against it (no forced logout).
        found = session.query(ActiveSession).filter(
            ActiveSession.session_token == hash_session_token(legacy_plaintext)).first()
        assert found is not None and found.id == legacy_id
        # The already-hashed row is untouched (not double-hashed).
        assert modern.session_token == modern_stored_before

        # Idempotent: a second run changes nothing.
        assert rehash_plaintext_session_tokens(session) == 0
    finally:
        session.close()


# --- the auth-flow invariants (pinned from source) ----------------------------------------------

def test_create_session_stores_the_hash_not_the_plaintext():
    src = _read("app/services/auth_service.py")
    assert "session_token=hash_session_token(session_token)" in src, (
        "_create_session must persist the hash, not the raw token")


def test_the_unused_session_lookup_stays_gone():
    """Requests are authorized by get_current_user, from the database row (by the token's hash). AuthService had a
    second session lookup that nothing called; it is gone, so it cannot drift from the one in use."""
    src = _read("app/services/auth_service.py")
    assert "def verify_session(" not in src


class _RedisRecorder:
    """A Redis client that records every command it is asked to run."""

    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def _command(*args, **kwargs):
            self.calls.append((name, args))
            return None
        return _command


class _SessionRows:
    """Just enough of a database session for AuthService._create_session and _terminate_session."""

    def __init__(self):
        self.added = []

    def add(self, row):
        self.added.append(row)

    def commit(self):
        pass

    def refresh(self, row):
        pass


def test_starting_and_ending_a_session_touch_no_redis_key(monkeypatch):
    """A session is its database row, which every request reads by the token's hash (get_current_user). Nothing has
    read a session from Redis since the second lookup went, so starting a session writes no session:<hash> key and
    ending one deletes none."""
    import uuid
    from types import SimpleNamespace
    from app.core.session_hash_utils import hash_session_token
    from app.services import auth_service as A

    redis = _RedisRecorder()
    monkeypatch.setattr(A, "redis_client", redis)
    monkeypatch.setattr(A, "_cache_guard_is_open", lambda now: False)   # the cache answers: a write would be made
    db = _SessionRows()
    service = A.AuthService(db)
    token = service._create_session(SimpleNamespace(id=uuid.uuid4()), None, "198.51.100.7", channel=service.WEB)
    row = db.added[0]
    assert row.session_token == hash_session_token(token) != token
    service._terminate_session(row)
    assert row.is_active is False
    assert redis.calls == [], redis.calls


def test_the_rehash_runs_at_boot():
    """Pin the CALL, not just the definition: a migration that is defined but never invoked leaves
    plaintext tokens at rest. Scope to the lifespan body so the def line can't satisfy this."""
    src = _read("app/api/api_server.py")
    start = src.index("async def lifespan")
    end = src.index("app.router.lifespan_context", start)   # the line that installs the lifespan
    lifespan_body = src[start:end]
    assert "_rehash_plaintext_session_tokens()" in lifespan_body, (
        "the boot rehash must be CALLED inside lifespan, not merely defined")


# Where the hash itself is handed from one function to the next: a session is followed by it through its renewals, and
# the plaintext of the later ones is known to nobody there. The module, and the one name that holds it.
HANDED_ON_AS_THE_HASH = {"app/core/live_session.py": "stored", "app/core/session_end.py": "stored_token",
                         "app/api/api_server.py": "stands"}


def test_no_plaintext_session_token_comparison_survives():
    """Every ActiveSession.session_token comparison, in ANY app module, must go through
    hash_session_token — globbed rather than a fixed file list so a new module can't reintroduce a
    plaintext comparison unguarded. (\\s* spans newlines, so a wrapped right-hand side is caught.)
    Or be with the hash that was handed on (HANDED_ON_AS_THE_HASH); the test below follows that one."""
    scanned = 0
    for path in sorted((ROOT / "app").glob("**/*.py")):
        src = path.read_text(encoding="utf-8")
        for m in re.finditer(r"\.session_token ==\s*([^\n]+)", src):
            scanned += 1
            rhs = m.group(1)
            handed_on = HANDED_ON_AS_THE_HASH.get(path.relative_to(ROOT).as_posix())
            assert "hash_session_token" in rhs or (handed_on and re.match(handed_on + r"\W", rhs)), (
                "%s compares session_token against a non-hashed value: %s"
                % (path.relative_to(ROOT), rhs.strip()))
    assert scanned >= 8, "expected the known session_token comparison sites to be scanned, got %d" % scanned


def test_what_is_handed_on_as_the_hash_was_hashed_or_read_from_a_row():
    """Each value of ``stored`` in app/core/live_session.py is the hash of a token or what a session's row says took its
    place, which is a hash as well; and whoever calls in from another module hashes first, or hands on what is one.
    Mutations: the plain token handed on, at the start of a download or by a caller; the plain token of the new session
    written in the row; why a session ended asked with the plain token."""
    path = "app/core/live_session.py"
    src = _read(path)
    given = re.findall(r"^ *(?:self\._)?stored = (.+)$", src, re.M)
    assert len(given) >= 4 and all(
        "hash_session_token(" in value or value in ("row.renewed_as", "goes_on_with") for value in given), given
    assert "goes_on_with = (self._ask or _ask_for_a_download)(self._claims, self._stored)" in src
    calls = []
    for module in sorted((ROOT / "app").glob("**/*.py")):
        if module != ROOT / path:
            calls += re.findall(r"live_session\.(?:stands_as|running_stands_as|note_use)\(([^\n]+)",
                                module.read_text(encoding="utf-8"))
    api = _read("app/api/api_server.py")
    assert len(calls) > 1 and [c for c in calls if "hash_session_token(" not in c] == ["db, stored, user_id)"], calls
    # The one that hands on what a session's row holds, for a sign-out that found its session renewed.
    assert api.count("    stored, user_id = session.session_token, session.user_id\n") == 1
    assert re.findall(r"\bstands = (.+)", api) == ["live_session.stands_as(db, stored, user_id)"]
    assert "    return reason_of_stored(db, hash_session_token(session_token))\n" in _read("app/core/session_end.py")
    asked = re.findall(r"session_end\.(?:by_an_administrator|reason_of_stored)\(db, (.+)\)", "".join(
        module.read_text(encoding="utf-8") for module in sorted((ROOT / "app").glob("**/*.py"))))
    assert asked == ["self._stored"], asked
    assert re.findall(r"\.renewed_as = (.+)", _read("app/services/sign_in.py")) == ["hash_session_token(new_session)"]
