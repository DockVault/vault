"""Why a session ended is told to its own page and to nobody else (app/core/session_end.py).

An account's sessions end with a password change, another change of how it signs in, or an administrator who ends them
all; its account can be switched off or locked. The request of an ended session is refused with the sentence it always
was, and one header says which of these it was. The mark behind the first three is written once the change is
committed, names the session that was kept, and is not told to a session signed in after it.

These run the real refusal (_user_for_token) and the real _revoke_sessions against a throwaway SQLite database and a
stand-in for the cache.
"""
import json
import uuid
from datetime import datetime, timedelta

import pytest
from fastapi import HTTPException

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as S  # noqa: E402
from app.core import redis_guard, session_end  # noqa: E402
from app.core.models import ActiveSession, RoleEnum, User  # noqa: E402
from app.core.security import create_access_token  # noqa: E402
from app.core.session_hash_utils import hash_session_token  # noqa: E402

pytestmark = pytest.mark.unit

SENTENCE = "Session has been terminated. Please login again."


class Cache:
    """The three commands the module uses, with what was asked for."""

    def __init__(self):
        self.held, self.expiry, self.down = {}, {}, False

    def _up(self):
        if self.down:
            raise ConnectionError("no cache")

    def set(self, key, value, ex=None):
        self._up()
        self.held[key], self.expiry[key] = value, ex

    def get(self, key):
        self._up()
        return self.held.get(key)


@pytest.fixture
def cache(monkeypatch):
    held = Cache()
    monkeypatch.setattr(session_end, "_redis", lambda: held)
    monkeypatch.setattr(redis_guard, "guard_is_open", lambda now: False)
    import app.services.auth_service as auth_service
    monkeypatch.setattr(auth_service, "is_token_denylisted", lambda token: False)
    return held


@pytest.fixture
def db(monkeypatch, tmp_path):
    import sqlalchemy as sa
    from sqlalchemy.orm import sessionmaker
    from app.core import push_notices
    from app.services import sign_in
    monkeypatch.setattr(S, "_guarded_publish_force", lambda channel, message: True)
    monkeypatch.setattr(S, "_sessions_turn", lambda db, user_id: None)
    monkeypatch.setattr(S, "_count_the_end_of_the_accounts_sessions", lambda db, user_id: None)
    monkeypatch.setattr(sign_in, "forget_provider_logout_hints", lambda db, ids: None)
    monkeypatch.setattr(push_notices, "forget_revoked", lambda db, **kw: None)
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'sessions.db'}")
    for table in (User.__table__, ActiveSession.__table__):
        table.create(engine)
    session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    yield session
    session.close()
    engine.dispose()


def _person(db):
    user = User(id=uuid.uuid4(), username=f"u_{uuid.uuid4().hex[:8]}", password_hash="x", role=RoleEnum.USER,
                is_active=True)
    db.add(user)
    db.commit()
    return user


def _signed_in(db, user, at=None):
    """The session token of a new session, and the access token its page holds."""
    plain = uuid.uuid4().hex
    db.add(ActiveSession(session_token=hash_session_token(plain), user_id=user.id, ip_address="198.51.100.7",
                         is_active=True, revoked=False, started_at=at or datetime.utcnow() - timedelta(minutes=5)))
    db.commit()
    return plain, create_access_token({"sub": str(user.id), "username": user.username, "session_token": plain,
                                       "is_temporary": False})


def _refused(db, token):
    with pytest.raises(HTTPException) as refusal:
        S._user_for_token(token, db)
    return refusal.value


@pytest.mark.parametrize("why", session_end.MARKED)
def test_the_refusal_of_an_ended_session_says_what_ended_it(db, cache, why):
    user = _person(db)
    _, token = _signed_in(db, user)
    S._revoke_sessions(db, user_id=user.id, actor_username="x", why=why)
    assert cache.held == {}, "marked before the change is committed"
    db.commit()
    refusal = _refused(db, token)
    assert (refusal.status_code, refusal.detail) == (401, SENTENCE)
    assert refusal.headers == {session_end.HEADER: why}
    # An older page reads the sentence, and takes one with the word password for a vault's.
    assert "password" not in refusal.detail.lower()
    assert list(cache.expiry.values()) == [session_end.KEPT_SECONDS] == [24 * 3600]


def test_a_change_that_is_rolled_back_marks_nothing(db, cache):
    user = _person(db)
    _signed_in(db, user)
    S._revoke_sessions(db, user_id=user.id, actor_username="x", why="password")
    db.rollback()
    db.commit()
    assert cache.held == {}


def test_a_session_signed_in_after_the_change_and_the_one_kept_are_not_told_of_it(db, cache):
    user = _person(db)
    kept, kept_token = _signed_in(db, user)
    _, old_token = _signed_in(db, user)
    S._revoke_sessions(db, user_id=user.id, actor_username="x", except_session_token=kept, why="sign_in")
    db.commit()
    _, new_token = _signed_in(db, user, at=datetime.utcnow() + timedelta(seconds=1))
    assert S._user_for_token(kept_token, db).id == user.id, "the session that made the change stands"
    # Both end later for another reason, which nothing says.
    S._revoke_sessions(db, user_id=user.id, actor_username="x")
    db.commit()
    assert _refused(db, old_token).headers == {session_end.HEADER: "sign_in"}
    assert _refused(db, kept_token).headers is None
    assert _refused(db, new_token).headers is None
    # The mark holds no token, only the stored hash of the one kept.
    assert kept not in json.dumps(cache.held)


@pytest.mark.parametrize("change,word", [
    ({"is_active": False}, "off"),
    ({"is_locked": True, "locked_until": None}, "locked"),
    # A lock that runs out by itself (wrong passwords) ends no session and is not told as one an administrator set.
    ({"is_locked": True, "locked_until": datetime.utcnow() + timedelta(minutes=5)}, None),
])
def test_an_account_switched_off_or_locked_is_told_as_that(db, cache, change, word):
    user = _person(db)
    _, token = _signed_in(db, user)
    for name, value in change.items():
        setattr(user, name, value)
    S._revoke_sessions(db, user_id=user.id, actor_username="x")
    db.commit()
    assert _refused(db, token).headers == ({session_end.HEADER: word} if word else None)


def test_without_the_cache_or_with_a_mark_it_cannot_read_the_refusal_stands_without_a_reason(db, cache):
    user = _person(db)
    _, token = _signed_in(db, user)
    S._revoke_sessions(db, user_id=user.id, actor_username="x", why="password")
    db.commit()
    key, at = next(iter(cache.held)), datetime.utcnow().isoformat()
    for value in ("not json", json.dumps({"why": "<b>", "at": at}), json.dumps({"at": at}),
                  json.dumps({"why": "password"})):
        cache.held[key] = value
        refusal = _refused(db, token)
        assert (refusal.status_code, refusal.detail, refusal.headers) == (401, SENTENCE, None)
    cache.down = True
    refusal = _refused(db, token)
    assert (refusal.status_code, refusal.detail, refusal.headers) == (401, SENTENCE, None)


def test_a_token_that_names_no_session_learns_nothing(db, cache):
    user = _person(db)
    _signed_in(db, user)
    S._revoke_sessions(db, user_id=user.id, actor_username="x", why="password")
    db.commit()
    unknown = create_access_token({"sub": str(user.id), "username": user.username, "session_token": "never-stored",
                                   "is_temporary": False})
    assert _refused(db, unknown).headers is None
    assert session_end.reason(db, "never-stored") is None


def test_every_change_of_how_an_account_signs_in_gives_its_reason():
    """Each place that ends all of an account's sessions says why, or is one whose reason is read from the account
    itself (switched off, locked) or is none of a person's (an account handed over, a right that ended)."""
    import ast
    from pathlib import Path
    root = Path(S.__file__).resolve().parents[1]
    given, silent = {}, {}
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for outer in ast.walk(tree):
            if not isinstance(outer, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(outer):
                if not isinstance(node, ast.Call):
                    continue
                name = getattr(node.func, "attr", getattr(node.func, "id", None))
                words = {k.arg: k.value for k in node.keywords}
                if name != "_revoke_sessions" or "user_id" not in words:
                    continue
                durable = words.get("durable")
                if isinstance(durable, ast.Constant) and durable.value is False:
                    continue                    # SFTP connections only: the web sessions stand
                if "why" in words:
                    given.setdefault(words["why"].value, set()).add(outer.name)
                else:
                    silent.setdefault(path.name, set()).add(outer.name)
    assert set(given) == set(session_end.MARKED), given
    assert silent == SILENT


# Where the sign-in page says "your account was turned off" or "locked", read from the account itself; and the ends
# that say only that the session has ended.
SILENT = {
    "api_server.py": {"update_user",                 # switched off, or locked
                      "_record_admin_grant"},        # made an administrator: a notice of its own tells the person
    "user_management_api.py": {"set_account_active", "update_user",    # switched off
                               "toggle_user_locked"},                  # locked
    "auditor_rights.py": {"_end_the_holders_sessions"},                # given the right to look into the records
    "run_admins.py": {"_end_what_it_holds"},         # a temporary administrator's account, deleted with its run
    "sso_freshness.py": {"end_access_on_refusal"},   # the organisation's sign-in refuses them: told by a notice
}
