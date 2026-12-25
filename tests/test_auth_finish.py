"""POST /auth/finish, driven in-process through the ASGI app: a one-time sign-in code becomes the sign-in it
stands for (the session, or the step that still follows), is spent by its first use, and needs the tab's
verifier or the app's PKCE verifier; without the code store the exchange is unavailable, never guessed."""
import json
import time
import types
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env
from _memory_db import MemoryDB

pytestmark = pytest.mark.unit


def _api():
    set_bare_api_env()
    import app.api.api_server as S
    return S


def _claims(token):
    import base64
    part = token.split(".")[1]
    part += "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part))


def _post(S, path, body):
    out = {}

    async def _drive():
        scope = {"type": "http", "http_version": "1.1", "method": "POST", "path": path,
                 "raw_path": path.encode(), "query_string": b"",
                 "headers": [(b"content-type", b"application/json")],
                 "client": ("127.0.0.1", 1234), "server": ("testserver", 80), "scheme": "http"}
        payload = json.dumps(body).encode()
        chunks = []

        async def receive():
            return {"type": "http.request", "body": payload, "more_body": False}

        async def send(msg):
            if msg["type"] == "http.response.start":
                out["status"] = msg["status"]
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))

        await S.app(scope, receive, send)
        out["body"] = json.loads(b"".join(chunks) or b"null")

    run_coroutine(_drive(), timeout=30)
    return out["status"], out["body"]


class _Redis:
    def __init__(self):
        self.rows = {}
        self.broken = False

    def set(self, key, value, ex=None, nx=False):
        if self.broken:
            raise ConnectionError("down")
        if nx and key in self.rows:
            return None
        self.rows[key] = value
        return True

    def getdel(self, key):
        if self.broken:
            raise ConnectionError("down")
        return self.rows.pop(key, None)


def _user(role="user", username="alice"):
    from app.core.models import RoleEnum
    now = datetime.now(timezone.utc)
    return types.SimpleNamespace(id=uuid.uuid4(), username=username, email=f"{username}@example.test",
                                 role=RoleEnum(role), is_active=True, is_locked=False, locked_until=None, sftp_enabled=True,
                                 sftp_password_auth=True, storage_quota_bytes=None, created_at=now, last_login=None,
                                 groups=[], password_hash="x")


@pytest.fixture
def finish(monkeypatch):
    S = _api()
    from app.core import rate_limiter as R, sign_in_codes
    from app.core.database import get_db
    from app.core.models import ActiveSession, PendingLogin, SystemSetting, User
    from app.core.rate_limiter import rate_limiter as _rl

    alice = _user()
    db = MemoryDB({User: [alice], PendingLogin: [], ActiveSession: [], SystemSetting: []})
    redis = _Redis()
    made = {"sessions": [], "audit": []}

    def _fake_db():
        yield db

    class _Audit:
        def __init__(self, db):
            pass

        def log_login_success(self, user, ip, is_temporary=False, methods=None, **through):
            made["audit"].append(("success", user.username, methods))

        def log_login_failure(self, username, ip, reason, *, account=None, login_identifier="username"):
            made["audit"].append(("failure", username, reason, getattr(account, "username", None)))

        def log_action(self, **kw):
            made["audit"].append(("action", kw.get("action")))

    def _create_session(self, user, temp_credential_id, ip, expires_at=None, channel=None, commit=True, passkey=None):
        made["sessions"].append((user.username, ip, channel))
        return "sess-" + user.username

    from app.services.auth_service import AuthService
    monkeypatch.setitem(S.app.dependency_overrides, get_db, _fake_db)
    monkeypatch.setattr(sign_in_codes, "_redis", lambda redis_arg: redis)
    monkeypatch.setattr(AuthService, "_create_session", _create_session)
    monkeypatch.setattr(S, "AuditLogger", _Audit)
    monkeypatch.setattr(S, "_login_second_factor_in_effect", lambda db, user: False)
    from app.core import sign_in_lockout
    monkeypatch.setattr(sign_in_lockout, "lock_in_force", lambda db, user_id, address, **kw: None)
    monkeypatch.setattr(S, "_fire_offloop", lambda fn, *a, **kw: None)
    monkeypatch.setattr(S, "_fire_action_email", lambda *a, **kw: None)
    monkeypatch.setattr(S, "_notify_users", lambda *a, **kw: None)
    # No Redis here: the general limiter skips while its breaker is open, and the route's own fail-closed
    # limiter is answered by hand.
    monkeypatch.setattr(_rl, "check_rate_limit", lambda *a, **kw: (True, 0, 0))
    R._cb_record_failure(time.time())
    try:
        yield types.SimpleNamespace(S=S, db=db, redis=redis, alice=alice, made=made, codes=sign_in_codes,
                                    PendingLogin=PendingLogin)
    finally:
        R._cb_record_success()


def _code(f, user, methods=("hwk",), **kw):
    verifier = f.codes.make_secret()
    record = f.codes.Handover(user_id=str(user.id), methods=list(methods), client_ip="10.0.0.1",
                              verifier_hash=f.codes.digest(verifier), **{"ended": 0, **kw})
    return f.codes.store(record, redis=f.redis), verifier


def test_a_user_verified_passkey_code_becomes_a_session_once(finish):
    f = finish
    code, verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    status, body = _post(f.S, "/auth/finish", {"code": code, "verifier": verifier})
    assert status == 200, body
    assert set(body) == {"access_token", "token_type", "user", "is_temporary", "is_scoped_temp"}
    claims = _claims(body["access_token"])
    assert claims["amr"] == ["hwk"] and "mfa_at" in claims and claims["session_token"] == "sess-alice"
    assert body["user"]["username"] == "alice" and body["is_temporary"] is False
    assert f.made["sessions"] == [("alice", "127.0.0.1", "web")]      # the request's address, not the record's
    assert ("success", "alice", ["hwk"]) in f.made["audit"]
    # Spent.
    status, body = _post(f.S, "/auth/finish", {"code": code, "verifier": verifier})
    assert status == 401 and f.made["sessions"] == [("alice", "127.0.0.1", "web")]


def test_a_passkey_without_user_verification_is_held_for_the_password(finish):
    f = finish
    code, verifier = _code(f, f.alice)
    status, body = _post(f.S, "/auth/finish", {"code": code, "verifier": verifier})
    assert status == 200, body
    assert body["access_token"] is None and body["stage"] == "password" and body["methods"] == ["password"]
    assert body["username"] == "alice" and _claims(body["pre_auth_token"])["methods_so_far"] == ["hwk"]
    assert f.made["sessions"] == []
    (pending,) = f.db.added
    assert pending.user_id == f.alice.id and pending.consumed_at is None


def test_a_wrong_or_missing_proof_spends_the_code_and_answers_alike(finish):
    f = finish
    code, verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    status, body = _post(f.S, "/auth/finish", {"code": code, "verifier": "not-it"})
    assert status == 401
    status, _ = _post(f.S, "/auth/finish", {"code": code, "verifier": verifier})
    assert status == 401                                              # the one guess was spent
    code, verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    assert _post(f.S, "/auth/finish", {"code": code})[0] == 401
    assert _post(f.S, "/auth/finish", {"code": "unknown", "verifier": "v"})[0] == 401
    assert _post(f.S, "/auth/finish", {"code": "", "verifier": "v"})[0] == 422
    assert f.made["sessions"] == []


def test_a_code_for_an_account_that_is_gone_or_inactive_is_refused_the_same_way(finish):
    f = finish
    code, verifier = _code(f, _user(username="ghost"), user_verified=True, passwordless_allowed=True)
    assert _post(f.S, "/auth/finish", {"code": code, "verifier": verifier})[0] == 401
    f.alice.is_active = False
    code, verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    assert _post(f.S, "/auth/finish", {"code": code, "verifier": verifier})[0] == 401
    assert f.made["sessions"] == []


def test_without_the_code_store_the_exchange_is_unavailable(finish):
    f = finish
    f.redis.broken = True
    status, body = _post(f.S, "/auth/finish", {"code": "x" * 43, "verifier": "v"})
    assert status == 503 and "unavailable" in body["detail"]


def test_the_limiter_refuses_too_many_tries_and_fails_closed_when_the_cache_is_down(finish, monkeypatch):
    f = finish
    from app.core.rate_limiter import RateLimiterUnavailable, rate_limiter as _rl
    code, verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    # Only the route's own bucket answers; the general limiter in the middleware keeps allowing.
    def _refuse(*a, **kw):
        return (False, 0, time.time() + 120) if kw.get("prefix") == "sign_in_finish" else (True, 0, 0)

    monkeypatch.setattr(_rl, "check_rate_limit", _refuse)
    status, body = _post(f.S, "/auth/finish", {"code": code, "verifier": verifier})
    assert status == 429 and f.redis.rows                   # refused before the code was spent

    def _down(*a, **kw):
        if kw.get("prefix") == "sign_in_finish":
            raise RateLimiterUnavailable("cache down")
        return (True, 0, 0)

    monkeypatch.setattr(_rl, "check_rate_limit", _down)
    status, body = _post(f.S, "/auth/finish", {"code": code, "verifier": verifier})
    assert status == 503 and "unavailable" in body["detail"] and f.redis.rows


def test_a_code_does_not_finish_a_sign_in_for_a_locked_account(finish):
    """A lock set after the proof and before the finish (an administrator's, a timed one, an automatic one from
    this address) refuses the finish with the lock's own answer, as the sign-in form would."""
    f = finish
    from app.core import sign_in_lockout
    from app.core.sign_in_lockout import Lock
    f.alice.is_locked = True
    code, verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    status, body = _post(f.S, "/auth/finish", {"code": code, "verifier": verifier})
    assert status == 403 and "locked" in body["detail"].lower() and f.made["sessions"] == []
    f.alice.is_locked = False
    lock = Lock(scope="address", locked_until=datetime.now(timezone.utc) + timedelta(minutes=5), source="x")
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(sign_in_lockout, "lock_in_force", lambda db, user_id, address, **kw: lock)
        code, verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
        status, body = _post(f.S, "/auth/finish", {"code": code, "verifier": verifier})
    assert status == 403 and f.made["sessions"] == []


def test_the_desktop_app_proves_itself_with_pkce(finish):
    f = finish
    code_verifier = f.codes.make_secret() + f.codes.make_secret()[:10]
    record = f.codes.Handover(user_id=str(f.alice.id), methods=["hwk"], client_ip=None, purpose="app",
                              user_verified=True, passwordless_allowed=True, ended=0,
                              code_challenge=f.codes.pkce_challenge(code_verifier))
    code = f.codes.store(record, redis=f.redis)
    assert _post(f.S, "/auth/finish", {"code": code, "verifier": code_verifier})[0] == 401   # wrong kind of proof
    code = f.codes.store(record, redis=f.redis)
    status, body = _post(f.S, "/auth/finish", {"code": code, "code_verifier": code_verifier})
    assert status == 200 and _claims(body["access_token"])["amr"] == ["hwk"]


def _post_with_headers(S, path, body):
    out = {}

    async def _drive():
        scope = {"type": "http", "http_version": "1.1", "method": "POST", "path": path, "raw_path": path.encode(),
                 "query_string": b"", "headers": [(b"content-type", b"application/json")],
                 "client": ("127.0.0.1", 1234), "server": ("testserver", 80), "scheme": "http"}
        payload = json.dumps(body).encode()
        chunks = []

        async def receive():
            return {"type": "http.request", "body": payload, "more_body": False}

        async def send(msg):
            if msg["type"] == "http.response.start":
                out["status"] = msg["status"]
                out["headers"] = {k.decode().lower(): v.decode() for k, v in msg["headers"]}
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))

        await S.app(scope, receive, send)
        out["body"] = json.loads(b"".join(chunks) or b"null")

    run_coroutine(_drive(), timeout=30)
    return out["status"], out["headers"], out["body"]


def test_a_busy_finish_says_to_start_again_because_its_code_is_spent(finish, monkeypatch):
    """The account's turn is held for longer than a sign-in waits. The pipeline's busy answer says "try again in
    a moment" with the wait, and this route passed it on: but the one-time code was spent by the try, so the page
    that waited and posted it again was told the code is not valid. The answer here says to start the sign-in
    again and gives no wait; any other refusal of the pipeline passes as it is."""
    from sqlalchemy.exc import OperationalError
    from app.services import sign_in
    f = finish

    def held(db, user_id):
        raise OperationalError("SELECT pg_advisory_xact_lock", {}, types.SimpleNamespace(pgcode="55P03"))
    monkeypatch.setattr(f.S, "_sessions_turn", held)
    code, verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    status, headers, body = _post_with_headers(f.S, "/auth/finish", {"code": code, "verifier": verifier})
    assert status == 503, body
    assert body == {"detail": "Signing in is busy right now. Start the sign-in again in a moment."}
    assert body["detail"] == sign_in.BUSY_START_AGAIN != sign_in.BUSY
    assert "retry-after" not in headers and f.made["sessions"] == []
    # The code is spent: posted again it is no code, which is why the answer did not say to try it again.
    monkeypatch.setattr(f.S, "_sessions_turn", lambda db, user_id: None)
    status, _headers, body = _post_with_headers(f.S, "/auth/finish", {"code": code, "verifier": verifier})
    assert status == 401 and body == {"detail": "This sign-in code is not valid; start again."}
    # Another refusal of the pipeline is not rewritten: its own status, words and headers.
    f.alice.is_locked = True
    code, verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    status, _headers, body = _post_with_headers(f.S, "/auth/finish", {"code": code, "verifier": verifier})
    assert status == 403 and "locked" in body["detail"].lower()


def test_a_real_code_that_is_refused_is_recorded_for_the_account_it_named(finish, monkeypatch):
    """Somebody redeems a sign-in code with a proof that is not the tab's: the code is spent and the person is
    told theirs is not valid. The account the code named is known, and the refusal is recorded as its failed
    sign-in. The same for a code whose account was turned off, or whose held sign-in ended, in the minute it
    lives. An unknown code names nobody and leaves nothing. The answer is the same in every case."""
    f = finish
    answers = []

    def redeem(code, **proof):
        status, body = _post(f.S, "/auth/finish", {"code": code, **proof})
        answers.append((status, body.get("detail")))

    def failures():
        return [row for row in f.made["audit"] if row[0] == "failure"]
    code, _verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    redeem(code, verifier="not-it")
    assert failures() == [("failure", "alice", "sign-in code proof mismatch", "alice")]
    code, _verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    redeem(code)                                                       # no proof at all
    assert len(failures()) == 2 and failures()[-1][2] == "sign-in code proof mismatch"
    # A held sign-in the code named that is no longer there.
    code, verifier = _code(f, f.alice, pending_id=str(uuid.uuid4()))
    redeem(code, verifier=verifier)
    assert failures()[-1] == ("failure", "alice", "sign-in code after its held sign-in ended", "alice")
    # The provider the sign-in came through refused the person after the code was made, in the minute it lives.
    from app.core import sign_in_codes
    asked = []
    monkeypatch.setattr(sign_in_codes, "_refused_since",
                        lambda db, provider_id, user_id, created_at: asked.append(provider_id) or True)
    through = str(uuid.uuid4())
    code, verifier = _code(f, f.alice, provider_id=through)
    redeem(code, verifier=verifier)
    assert asked == [through]
    assert failures()[-1] == ("failure", "alice", "sign-in code after the provider refused the person", "alice")
    assert failures()[-1][2] == sign_in_codes.REFUSED_SINCE
    monkeypatch.setattr(sign_in_codes, "_refused_since", lambda db, provider_id, user_id, created_at: False)
    # The account turned off meanwhile.
    f.alice.is_active = False
    code, verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    redeem(code, verifier=verifier)
    assert failures()[-1] == ("failure", "alice", "sign-in code for an account that cannot sign in", "alice")
    f.alice.is_active = True
    # Nobody to record it for: an unknown code, a spent one, a code for an account that is gone.
    before = len(f.made["audit"])
    redeem("unknown", verifier="v")
    redeem(code, verifier=verifier)
    code, verifier = _code(f, _user(username="ghost"), user_verified=True, passwordless_allowed=True)
    redeem(code, verifier=verifier)
    assert len(f.made["audit"]) == before
    # A code that stands for an invitation accepted through a provider has no account yet: the provider is named.
    record = f.codes.Handover(user_id="", methods=[], client_ip="10.0.0.1", verifier_hash=f.codes.digest("tab"),
                              provider_id="p-1", ended=0,
                              invitation={"invitation_id": "i-1", "answer": {"subject": "s-1", "issuer": "https://idp.example.org"}})
    redeem(f.codes.store(record, redis=f.redis), verifier="not-it")
    assert f.made["audit"][-1] == ("action", "sso_sign_in_refused") and len(failures()) == 5
    # One answer for all of them, and no session.
    assert set(answers) == {(401, "This sign-in code is not valid; start again.")} and f.made["sessions"] == []
    # A record that cannot be written changes nothing of the answer.
    class Broken:
        def __init__(self, db):
            raise RuntimeError("the audit log is down")
    monkeypatch.setattr(f.S, "AuditLogger", Broken)
    code, _verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    assert _post(f.S, "/auth/finish", {"code": code, "verifier": "not-it"})[0] == 401


def test_the_code_store_says_why_it_refused_a_real_code_to_whoever_asks(finish):
    f = finish
    why = []
    code, verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    assert f.codes.take(code, verifier="not-it", redis=f.redis, refused=why) is None
    ((record, reason),) = why
    assert record.user_id == str(f.alice.id) and reason == f.codes.PROOF_MISMATCH
    assert f.codes.take(code, verifier=verifier, redis=f.redis, refused=why) is None and len(why) == 1      # spent
    assert f.codes.take("unknown", verifier="v", redis=f.redis, refused=why) is None and len(why) == 1
    # Nobody asks: refused the same, and nothing is kept.
    code, _verifier = _code(f, f.alice)
    assert f.codes.take(code, verifier="not-it", redis=f.redis) is None
    # The right proof gives the record, and adds nothing.
    code, verifier = _code(f, f.alice)
    assert f.codes.take(code, verifier=verifier, redis=f.redis, refused=why).user_id == str(f.alice.id) and len(why) == 1


def test_a_lock_wait_anywhere_in_the_exchange_of_a_code_says_to_start_again(finish, monkeypatch):
    """The code is spent before anything else. A statement of the exchange outside the pipeline's judging step
    (the account read back, an invitation accepted through a provider) waits for a lock for longer than a request
    waits. The application's answer said "try again in a moment" with a wait, for a code that is no code any
    more: the exchange says to start the sign-in again, and gives no wait."""
    from sqlalchemy.exc import OperationalError
    f = finish

    class Waited(Exception):
        pgcode = "55P03"

    def waits_too_long(db, handover, **kw):
        raise OperationalError("SELECT 1 FROM users WHERE id = %(id)s FOR UPDATE", {"id": "an-id"}, Waited())
    monkeypatch.setattr(f.codes, "to_result", waits_too_long)
    code, verifier = _code(f, f.alice, user_verified=True, passwordless_allowed=True)
    status, headers, body = _post_with_headers(f.S, "/auth/finish", {"code": code, "verifier": verifier})
    assert status == 503 and body == {"detail": "Signing in is busy right now. Start the sign-in again in a moment."}
    assert "retry-after" not in headers and f.made["sessions"] == []
