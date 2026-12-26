"""Every sign-in made with a passkey ends when the passkey is removed (offline, a real SQLite database;
app/core/passkey_sessions.py, app/api/api_server.py remove_my_passkey; test_passkey_sessions_pg.py: two at once).

Anna's password was stolen, and whoever has it added a passkey and signed in with it. She removes the passkey under Your
account. Until now that ended nothing: the stranger's session stayed, and could be renewed for as long as the vault
allows. A session now says with which passkey it was made. The ones a passkey made end with it, in whatever step of the
sign-in it was shown, and so do the ones that do not say, written by an earlier release. The session she removes it in
stays.
"""
import types
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException, Request

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env
from _vault_on_sqlite import every_table

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import passkey_sessions, session_end, webauthn_settings  # noqa: E402
from app.core.models import (ActiveSession, AuditLog, PendingLogin, RoleEnum, User,  # noqa: E402
                             UserSSHKey, WebAuthnCredential)
from app.core.session_hash_utils import hash_session_token  # noqa: E402
from app.services import auth_service, sign_in  # noqa: E402

pytestmark = pytest.mark.unit

SIGNED_IN = Request({"type": "http", "method": "POST", "path": "/", "raw_path": b"/", "query_string": b"",
                     "headers": [(b"authorization", b"Bearer t")]})


class _Cache(dict):
    def set(self, key, value, ex=None, **_more):
        self[key] = value
        return True


@pytest.fixture
def db(monkeypatch):
    cache = _Cache()
    monkeypatch.setattr(session_end, "_redis", lambda: cache)
    # A test before this one may have found no Redis: for some seconds after that nobody asks it again.
    monkeypatch.setattr(session_end.redis_guard, "guard_is_open", lambda now: False)
    monkeypatch.setattr(auth_service, "denylist_token", lambda token, ttl: None)
    monkeypatch.setattr(auth_service, "is_session_denylisted", lambda stored: False)
    monkeypatch.setattr(api, "_force_close_after_commit", lambda *a, **k: None)
    monkeypatch.setattr(api, "_login_second_factor_in_effect", lambda db, user: False)
    monkeypatch.setattr(api, "_second_factor_effective", lambda db, user, **k: {
        "required": False, "in_effect": False, "state": "optional", "source": "none"})
    monkeypatch.setattr(webauthn_settings, "enabled", lambda: True)
    monkeypatch.setattr(webauthn_settings, "address_now", lambda: "vault.example.test")
    monkeypatch.setattr(api, "_notify_users", lambda *a, **k: None)
    monkeypatch.setattr(api, "_email_about_the_sign_in", lambda *a, **k: None)
    with every_table() as session:
        session.cache = cache
        yield session


def _account(db, name="anna"):
    user = User(username=name, email=f"{name}@example.com", password_hash="x", role=RoleEnum.USER, is_active=True,
                is_locked=False, sessions_ended=0)
    db.add(user)
    db.commit()
    return user


def _key(db, user, label="a key"):
    key = WebAuthnCredential(id=uuid.uuid4(), user_id=user.id, credential_id=uuid.uuid4().bytes, public_key_cose=b"key",
                             cose_alg=-7, sign_count=0, rp_id="vault.example.test", uv_initialized=True,
                             discoverable=True, label=label, asked_after_password=False, created_at=datetime.utcnow())
    db.add(key)
    db.commit()
    return key


def _session(db, user, plain, passkey, *, channel="web", temporary=None):
    row = ActiveSession(session_token=hash_session_token(plain), user_id=user.id, ip_address="203.0.113.7",
                        expires_at=datetime.utcnow() + timedelta(days=1), channel=channel, passkey_id=passkey,
                        temp_credential_id=temporary)
    db.add(row)
    db.commit()
    return row


def _stands(db, plain):
    db.expire_all()
    row = db.query(ActiveSession).filter(ActiveSession.session_token == hash_session_token(plain)).one()
    return not row.revoked


def _remove(db, user, key, *, own, monkeypatch):
    """The route itself, after its step-up, from the session ``own``."""
    monkeypatch.setattr(api, "_current_session_token", lambda request: own)
    route = api.remove_my_passkey
    while hasattr(route, "__wrapped__"):
        route = route.__wrapped__
    return run_coroutine(route(passkey_id=key.id, request=SIGNED_IN, current_user=user, db=db))


def test_the_sign_ins_a_passkey_made_end_with_it_and_the_one_it_is_removed_in_stays(db, monkeypatch):
    """Mutations: nothing ended; every session ended; the ones that do not say left; the owner's own ended; a session
    over SFTP or of a temporary credential, neither of which takes a passkey, ended because it does not say."""
    anna, ben = _account(db), _account(db, "ben")
    theirs, hers = _key(db, anna, "not hers"), _key(db, anna, "hers")
    credential = uuid.uuid4()
    for name, passkey, more in (
            ("the stranger's", str(theirs.id), {}), ("with her own key", str(hers.id), {}),
            ("with the password", passkey_sessions.NO_PASSKEY, {}), ("from before", None, {}),
            ("over SFTP from before", None, {"channel": "sftp"}),
            ("temporary from before", None, {"temporary": credential}), ("her own", str(theirs.id), {})):
        _session(db, anna, name, passkey, **more)
    _session(db, ben, "ben's", None)
    counted = anna.sessions_ended

    out = _remove(db, anna, theirs, own="her own", monkeypatch=monkeypatch)

    assert out == {"removed": True, "older_sign_ins_ended": True}
    ended = [n for n in ("the stranger's", "with her own key", "with the password", "from before",
                         "over SFTP from before", "temporary from before", "her own", "ben's") if not _stands(db, n)]
    assert ended == ["the stranger's", "from before"]
    # Each of them is told why on its sign-in page, and no other session is: hers may end tomorrow for another reason.
    assert session_end.reason(db, "the stranger's") == session_end.reason(db, "from before") == session_end.SIGN_IN
    assert session_end.reason(db, "her own") is None and session_end.reason(db, "with her own key") is None
    # The account's sessions were not ended as a whole: a sign-in of hers that is under way elsewhere goes on.
    assert db.get(User, anna.id).sessions_ended == counted
    (row,) = [r for r in db.query(AuditLog).all() if r.action == "passkey_removed"]
    assert row.details == {"passkey_id": str(theirs.id), "sessions_closed": 2}


def test_the_notice_of_a_removal_says_what_else_of_a_strangers_stays(db, monkeypatch):
    """Whoever added the passkey knew the password, and could make more while they were in: an SSH key, a temporary
    credential. The notice of the removal is where the person reads of it. Mutation: the removal alone told."""
    said = []
    monkeypatch.setattr(api, "_passkey_notice", lambda db, user, title, change, **kw: said.append((title, change)))
    anna = _account(db)
    key = _key(db, anna, "Linux computer")
    db.add(UserSSHKey(id=uuid.uuid4(), user_id=anna.id, name="laptop", key_type="ssh-ed25519",
                      public_key="ssh-ed25519 laptop", fingerprint="SHA256:laptop"))
    db.commit()
    _session(db, anna, "her own", passkey_sessions.NO_PASSKEY)
    _remove(db, anna, key, own="her own", monkeypatch=monkeypatch)
    assert said == [("A passkey was removed from your account",
                     'You removed the passkey "Linux computer" from your account. Whoever was signed in with it is '
                     "signed out. If somebody else added it, change your password too. Your account also has 1 SSH key: that "
                     "stays. Look at your SSH keys under Your account, and remove any you do not recognise.")]


def test_a_removal_with_nothing_older_says_so(db, monkeypatch):
    anna = _account(db)
    key = _key(db, anna)
    _session(db, anna, "her own", passkey_sessions.NO_PASSKEY)
    assert _remove(db, anna, key, own="her own", monkeypatch=monkeypatch) == {
        "removed": True, "older_sign_ins_ended": False}


def test_her_own_session_is_kept_as_what_it_was_renewed_as(db, monkeypatch):
    """"Stay signed in" pressed in another tab while the removal waited: her session is the one in its place now.
    Mutation: the session the request came with is kept as it was sent, and the one she is in ends."""
    anna = _account(db)
    key = _key(db, anna)
    old = _session(db, anna, "her own", str(key.id))
    _session(db, anna, "renewed", str(key.id))
    old.revoked, old.is_active, old.renewed_as = True, False, hash_session_token("renewed")
    db.commit()
    monkeypatch.setattr(api, "_session_still_stands_in_the_turn", lambda *a, **k: None)
    _remove(db, anna, key, own="her own", monkeypatch=monkeypatch)
    assert _stands(db, "renewed")


@pytest.mark.parametrize("kept", ["key", None, passkey_sessions.NO_PASSKEY])
def test_a_renewed_session_says_what_the_one_before_it_said(db, monkeypatch, kept):
    """"Stay signed in" makes a new session. Mutations: the new one says it was made without a passkey, so the removal
    misses it; a session that does not say is renewed as one that does."""
    anna = _account(db)
    key = _key(db, anna)
    passkey = str(key.id) if kept == "key" else kept
    _session(db, anna, "before", passkey)
    now = int(datetime.now(timezone.utc).timestamp())
    renewed = sign_in.renew(db, anna, {
        "sub": str(anna.id), "username": "anna", "session_token": "before", "is_temporary": False, "iat": now - 60,
        "exp": now + 600, "auth_time": now - 60, "amr": ["pwd"]}, client_ip="203.0.113.7")
    from app.core.security import verify_access_token
    after = verify_access_token(renewed.access_token)["session_token"]
    row = db.query(ActiveSession).filter(ActiveSession.session_token == hash_session_token(after)).one()
    assert (row.passkey_id, _stands(db, after)) == (passkey, True)
    if kept != passkey_sessions.NO_PASSKEY:
        _session(db, anna, "hers", passkey_sessions.NO_PASSKEY)
        _remove(db, anna, key, own="hers", monkeypatch=monkeypatch)
        assert not _stands(db, after) and _stands(db, "hers")


def _finish(db, user, methods, **more):
    from app.core.security import verify_access_token
    done = sign_in.complete_sign_in(db, sign_in.SignInResult(user, methods, "203.0.113.7", **more))
    session = verify_access_token(done.access_token)["session_token"]
    return db.query(ActiveSession).filter(ActiveSession.session_token == hash_session_token(session)).one().passkey_id


def test_each_sign_in_says_with_which_passkey_it_was_made(db, monkeypatch):
    """The passkey alone, before the password (the password's own door makes that session), after it, and none.
    Mutations: the session the password's door made not written; the passkey of a held sign-in lost on the way."""
    monkeypatch.setattr(api, "_passkey_passwordless_allowed", lambda db, user: True)
    anna = _account(db)
    key = _key(db, anna)
    named = str(key.id)
    assert _finish(db, anna, ["swk"], passkey_id=named, user_verified=True, passwordless_allowed=True) == named
    assert _finish(db, anna, ["pwd", "swk"], passkey_id=named) == named
    assert _finish(db, anna, ["pwd"]) == passkey_sessions.NO_PASSKEY
    # The passkey first, held for the password, which then makes the session itself.
    held = sign_in.begin_pending(db, sign_in.SignInResult(anna, ["swk"], "203.0.113.7", passkey_id=named),
                                 sign_in.STAGE_PASSWORD)
    pending = db.query(PendingLogin).filter(PendingLogin.consumed_at.is_(None)).one()
    from app.core.security import verify_access_token
    pending._passkey_id = verify_access_token(held.body["pre_auth_token"])["passkey"]
    pending._methods_so_far, pending._stage = ("swk",), sign_in.STAGE_PASSWORD
    _session(db, anna, "made by the password", passkey_sessions.NO_PASSKEY)
    assert _finish(db, anna, ["swk", "pwd"], pending=pending, session_token="made by the password") == named
    # A sign-in over SFTP, with the password or a key.
    token = auth_service.AuthService(db).create_sftp_key_session(anna, "203.0.113.7")
    assert db.query(ActiveSession).filter(
        ActiveSession.session_token == hash_session_token(token)).one().passkey_id == passkey_sessions.NO_PASSKEY


def test_a_passkey_after_the_password_is_written_down_with_the_sign_in(db, monkeypatch):
    """The second step met by a passkey, by its own route. Mutation: the route does not say which passkey it was."""
    from app.core import rate_limiter
    anna = _account(db)
    key = _key(db, anna)
    limiter = types.SimpleNamespace(check_rate_limit=lambda **k: (True, 0, 0))
    monkeypatch.setattr(rate_limiter, "rate_limiter", limiter)
    monkeypatch.setattr(api, "get_client_ip", lambda request: "203.0.113.7")
    monkeypatch.setattr(api, "_passkeys_enabled", lambda db: True)
    monkeypatch.setattr(api, "_sf_login_methods", lambda db, user: ["passkey"])
    monkeypatch.setattr(api, "_passkey_policy", lambda db: None)
    monkeypatch.setattr(api, "_passkey_assert", lambda *a, **k: (key, types.SimpleNamespace(uv=True)))
    monkeypatch.setattr(sign_in, "too_many_attempts", lambda db, pending: None)
    for what in ("provider_of", "provider_mfa_of", "ended_of"):
        monkeypatch.setattr(sign_in, what, lambda pending: None)
    results = []
    monkeypatch.setattr(sign_in, "finish", lambda db, result: (
        results.append(result), sign_in.PendingStep(sign_in.STAGE_PASSWORD, {}))[1])
    pending = types.SimpleNamespace(_methods_so_far=("pwd",))
    body = types.SimpleNamespace(challenge_id="c", credential={})
    run_coroutine(api.passkey_second_factor_verify(body, None, (anna, pending), db))
    assert [(r.methods, r.passkey_id) for r in results] == [(["pwd", "hwk"], str(key.id))]


@pytest.mark.parametrize("how", ["removed", "retired", "another account's", "no id"])
def test_a_sign_in_under_way_ends_with_the_passkey_it_began_with(db, monkeypatch, how):
    """Held for the password, or about to be written, when the passkey is taken away: refused in the account's turn, and
    the session its password made goes too. Mutation: the passkey not asked for again there."""
    monkeypatch.setattr(api, "_passkey_passwordless_allowed", lambda db, user: True)
    anna = _account(db)
    key = _key(db, anna)
    named = str(key.id)
    if how == "removed":
        db.delete(key)
    elif how == "retired":
        key.retired_at = datetime.utcnow()
    elif how == "another account's":
        key.user_id = _account(db, "ben").id
    else:
        named = "not an id"
    db.commit()
    _session(db, anna, "made by the password", passkey_sessions.NO_PASSKEY)
    for step in (lambda r: sign_in.complete_sign_in(db, r),
                 lambda r: sign_in.begin_pending(db, r, sign_in.STAGE_PASSWORD)):
        with pytest.raises(HTTPException) as refused:
            step(sign_in.SignInResult(anna, ["swk", "pwd"], "203.0.113.7", passkey_id=named,
                                      session_token="made by the password"))
        assert (refused.value.status_code, refused.value.detail) == (401, sign_in.EXPIRED)
    assert db.query(ActiveSession).count() == 0


def test_the_list_says_beforehand_whether_older_sign_ins_end_too(db):
    """Mutations: her own session counted, one that has run out, one over SFTP."""
    anna = _account(db)
    for name, more in (("her own", {}), ("over SFTP", {"channel": "sftp"})):
        _session(db, anna, name, None, **more)
    _session(db, anna, "run out", None).expires_at = datetime.utcnow() - timedelta(minutes=1)
    db.commit()
    kept = hash_session_token("her own")
    assert passkey_sessions.any_that_does_not_say(db, anna.id, kept=kept) is False
    _session(db, anna, "elsewhere", None)
    assert passkey_sessions.any_that_does_not_say(db, anna.id, kept=kept) is True
