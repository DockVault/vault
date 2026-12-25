"""Signing in with a passkey, through the ASGI app against an in-memory database and a software authenticator:
the one-shape challenge answer, the pipeline's table row by row (a user-verified passkey of a user is the whole
sign-in; an administrator, an auditor and a key without user verification add the password), the refusals
(unknown key, another account's challenge, replay, a lockout in force), the key's counters after a sign-in, and
the challenge limiter. Offline: a fake challenge store, the records observed."""
import json
import time
import types
import uuid
from datetime import datetime

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env
from _memory_db import MemoryDB
from _webauthn_softauth import FLAG, SoftAuthenticator

pytestmark = pytest.mark.unit

ORIGIN = "https://vault.example.test"
RP_ID = "vault.example.test"


def _api():
    set_bare_api_env()
    import app.api.api_server as S
    return S


class DB(MemoryDB):
    def add(self, obj):
        super().add(obj)
        # A row gets its id as a flush would give it (the model's default), so a token can name it.
        if getattr(obj, "id", None) is None and hasattr(type(obj), "id"):
            obj.id = uuid.uuid4()
        self.rows_of(type(obj)).append(obj)


class FakeRedis:
    def __init__(self):
        self.rows = {}

    def set(self, key, value, ex=None, nx=False):
        if nx and key in self.rows:
            return None
        self.rows[key] = value
        return True

    def getdel(self, key):
        return self.rows.pop(key, None)


def _call(S, method, path, body=None):
    out = {}

    async def _drive():
        hdrs = [(b"content-type", b"application/json")]
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
                 "query_string": b"", "headers": hdrs, "client": ("203.0.113.9", 1234), "server": ("testserver", 80),
                 "scheme": "https"}
        payload = json.dumps(body).encode() if body is not None else b""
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


def _claims(token):
    import base64
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _user(username="alice", role="user", **extra):
    from app.core.models import RoleEnum
    now = datetime.utcnow()
    fields = dict(id=uuid.uuid4(), username=username, email=f"{username}@example.test", role=RoleEnum(role), is_active=True,
                  is_locked=False, locked_until=None, password_hash="x", second_factor_reset_at=None, created_at=now,
                  last_login=None, sftp_enabled=True, sftp_password_auth=True, storage_quota_bytes=None, groups=[],
                  failed_login_attempts=0, sessions_ended=0)
    fields.update(extra)
    return types.SimpleNamespace(**fields)


class Harness:
    def __init__(self, monkeypatch, users, *, lock=None, auditor=False):
        from app.core import rate_limiter as R
        from app.core import sign_in_lockout, webauthn_challenges as wc
        from app.core.database import get_db
        from app.core.models import (ActiveSession, PendingLogin, SecondFactorAction, SecondFactorEnrollment,
                                     SecondFactorRecoveryCode, SystemSetting, User, WebAuthnCredential)
        from app.services import webauthn_service as ws
        from app.services.auth_service import AuthService
        self.S = S = _api()
        self.users = users
        self.redis = FakeRedis()
        self.db = DB({User: list(users), WebAuthnCredential: [], SecondFactorEnrollment: [], SecondFactorRecoveryCode: [],
                      SecondFactorAction: [], SystemSetting: [], PendingLogin: [], ActiveSession: []})
        monkeypatch.setitem(S.app.dependency_overrides, get_db, lambda: self.db)
        monkeypatch.setattr(wc, "_redis", lambda redis: self.redis)
        monkeypatch.setattr(ws, "relying_party", lambda name: ws.RelyingParty(rp_id=RP_ID, origin=ORIGIN, name="DockVault"))
        monkeypatch.setattr(S, "_login_identifier", lambda db: "username")
        monkeypatch.setattr(S, "_login_second_factor_in_effect", lambda db, user: False)
        monkeypatch.setattr(S, "_second_factor_effective", lambda db, user: {"state": "optional", "in_effect": False,
                                                                                "required": False})
        monkeypatch.setattr(S, "_sf_user_group_ids", lambda db, u: [])
        monkeypatch.setattr(sign_in_lockout, "lock_in_force", lambda db, user_id, address, **kw: lock)
        monkeypatch.setattr(sign_in_lockout, "count_at_limit", lambda db, user_id, address, **kw: None)
        from app.core import auditor_rights
        monkeypatch.setattr(auditor_rights, "auditor_live", lambda db, user, now=None: types.SimpleNamespace(live=auditor))
        monkeypatch.setattr(auditor_rights, "open_grant", lambda db, user_id, **kw: (
            types.SimpleNamespace(status="active", approved_credential_ids=[]) if auditor else None))
        self.failures, self.audits, self.counted, self.monitor = [], [], [], []

        class _Audit:
            def __init__(_self, db):
                pass

            def log_login_success(_self, user, ip, is_temporary=False, methods=None, **through):
                self.audits.append(("success", user.username, list(methods or [])))

            def log_login_failure(_self, username, ip, reason, **kw):
                self.failures.append((username, reason, kw.get("login_identifier")))
                return None

            def log_action(_self, **kw):
                self.audits.append(("action", kw.get("action")))

            def build_row(_self, **kw):
                # A record written in the caller's own transaction (an authenticator set up at a held sign-in).
                self.audits.append(("action", kw.get("action")))
                return types.SimpleNamespace(**kw)

            def log_second_factor_failure(_self, user, ip_address=None, details=None):
                self.audits.append(("action", "second_factor_failed"))
        monkeypatch.setattr(S, "AuditLogger", _Audit)
        monkeypatch.setattr(AuthService, "_record_failed_login", lambda _self, name, ip, user=None: self.counted.append(name))
        monkeypatch.setattr(S, "_record_failed_login_bg", lambda *a, **k: self.monitor.append(a[:3]))
        monkeypatch.setattr(S, "_fire_offloop", lambda fn, *a, **kw: fn(*a, **kw) if fn is S._record_failed_login_bg else None)
        monkeypatch.setattr(S, "_fire_action_email", lambda *a, **kw: None)
        monkeypatch.setattr(S, "_notify_users", lambda *a, **kw: None)
        self.limiter = []
        from app.core.rate_limiter import rate_limiter
        monkeypatch.setattr(rate_limiter, "check_rate_limit", lambda *a, **kw: (self.limiter.append(kw.get("prefix")) or (True, 1, 0)))
        R._cb_record_failure(time.time())

    def enroll(self, user, *, backup_eligible=False, label="key", sign_count=0, provisional=False):
        """A registered passkey for ``user`` made by a fresh software authenticator (flags as registered)."""
        from app.core.models import WebAuthnCredential
        from fido2.cose import CoseKey
        auth = SoftAuthenticator()
        auth.user_handle = user.id.bytes
        cose = auth.cose_public_key
        row = WebAuthnCredential(id=uuid.uuid4(), user_id=user.id, credential_id=auth.credential_id,
                                 public_key_cose=__import__("fido2.cbor", fromlist=["encode"]).encode(dict(cose)),
                                 cose_alg=cose.ALGORITHM, sign_count=sign_count, transports=["internal"], aaguid=None,
                                 backup_eligible=backup_eligible, backup_state=backup_eligible, uv_initialized=True,
                                 discoverable=True, label=label, created_at=datetime.utcnow(), last_used_at=None,
                                 created_by_session=None, provisional_until=datetime(2999, 1, 1) if provisional else None,
                                 retired_at=None, prf_slot_id=None)
        self.db.rows_of(WebAuthnCredential).append(row)
        return auth, row

    def options(self, username=None):
        return _call(self.S, "POST", "/auth/passkeys/sign-in/options", {"username": username} if username else {})

    def sign_in(self, auth, *, username=None, flags=FLAG.UP | FLAG.UV, sign_count=1, origin=ORIGIN, **kw):
        status, body = self.options(username)
        assert status == 200, body
        credential = auth.get_assertion(body["options"], origin, flags=flags, sign_count=sign_count, **kw)
        return _call(self.S, "POST", "/auth/passkeys/sign-in/verify",
                     {"challenge_id": body["challenge_id"], "credential": credential})


# --------------------------------------------------------------------------- the challenge

def test_the_options_are_the_same_for_every_caller_and_look_nobody_up(monkeypatch):
    """No name, an unknown name, a known name without passkeys, a known name with passkeys (by username and by email
    under every identifier policy): one answer, apart from the challenge. allowCredentials is always empty, the key
    sets are equal, and the route reads no account and no passkey, so it cannot tell anyone which names exist or hold
    passkeys."""
    alice, bob = _user(), _user("bob")
    h = Harness(monkeypatch, [alice, bob])
    auth, row = h.enroll(alice)
    from app.core.models import User, WebAuthnCredential
    read = []
    real_query = h.db.query

    def query(*entities):
        read.append(entities)
        return real_query(*entities)
    monkeypatch.setattr(h.db, "query", query)
    answers = []
    for policy in ("username", "email", "either"):
        monkeypatch.setattr(h.S, "_login_identifier", lambda db, policy=policy: policy)
        for name in (None, "nobody", "bob", "alice", "alice@example.test"):
            status, body = h.options(name)
            assert status == 200, body
            answers.append(body)
    first = answers[0]
    for body in answers:
        pk = body["options"]["publicKey"]
        assert pk["allowCredentials"] == [] and pk["rpId"] == RP_ID and pk["userVerification"] == "required"
        assert set(body) == set(first) == {"challenge_id", "options", "expires_in"} and body["expires_in"] == 300
        assert set(body["options"]) == set(first["options"]) and set(pk) == set(first["options"]["publicKey"])
        same = {k: v for k, v in pk.items() if k != "challenge"}
        assert same == {k: v for k, v in first["options"]["publicKey"].items() if k != "challenge"}
    assert len({body["options"]["publicKey"]["challenge"] for body in answers}) == len(answers)
    assert not [e for e in read if User in e or WebAuthnCredential in e], read
    # Every challenge is bound to nobody and offers nothing.
    stored = [json.loads(v) for k, v in h.redis.rows.items() if "challenge" in k or v.startswith("{")]
    stored = [s for s in stored if s.get("purpose") == "sign_in"]
    assert len(stored) == len(answers) and all(s["user_id"] is None and s["allow_ids"] == [] for s in stored)
    # Its own limiter, not the login throttle.
    assert h.limiter.count("passkey_challenge") == len(answers)
    # A known name with keys signs in through the same answer, by the key's own user handle.
    status, body = h.sign_in(auth, username="bob")
    assert status == 200, body


# --------------------------------------------------------------------------- the table

def test_a_user_verified_passkey_of_a_user_is_the_whole_sign_in(monkeypatch):
    alice = _user()
    h = Harness(monkeypatch, [alice])
    auth, row = h.enroll(alice, backup_eligible=True)
    # A synced key asserts with the backup flags set (eligible and backed up), as it was registered.
    status, body = h.sign_in(auth, username="alice", sign_count=0, flags=FLAG.UP | FLAG.UV | FLAG.BE | FLAG.BS)
    assert status == 200, body
    assert "access_token" in body and body["is_temporary"] is False and body["user"]["username"] == "alice"
    claims = _claims(body["access_token"])
    # A user-verified passkey is two kinds of proof in one (possession and the person): mfa_at is set.
    assert claims["amr"] == ["swk"] and "mfa_at" in claims and claims["sub"] == str(alice.id)
    assert h.audits == [("success", "alice", ["swk"])] and h.failures == []
    # The key remembers the sign-in: the synced flag as seen, the counter, the time.
    assert row.last_used_at is not None and row.backup_state is True and row.sign_count == 0
    # A device-bound key is hwk.
    carol = _user("carol")
    h2 = Harness(monkeypatch, [carol])
    auth2, row2 = h2.enroll(carol, backup_eligible=False)
    status, body = h2.sign_in(auth2, sign_count=7)          # discoverable: no name, the user handle names the owner
    assert status == 200 and _claims(body["access_token"])["amr"] == ["hwk"] and row2.sign_count == 7


def _an_offered_key(monkeypatch, *, demanded=True, asked=False, **user):
    """Somebody who took the vault's offer (the key is not asked for after the password), and what they are told."""
    alice = _user(**user)
    h = Harness(monkeypatch, [alice])
    auth, row = h.enroll(alice, label="Windows computer")
    row.asked_after_password = asked
    told = []
    monkeypatch.setattr(h.S, "_login_second_factor_in_effect", lambda db, user: demanded)
    monkeypatch.setattr(h.S, "_passkey_notice", lambda db, user, title, change, **kw: told.append((title, change, kw)))
    return h, alice, auth, row, told


def test_where_a_factor_is_demanded_the_offered_passkey_becomes_it_at_its_first_sign_in(monkeypatch):
    """The vault begins to ask for a second factor. Everybody sets one up at their next sign-in; somebody who took
    the offer signs in with the key, past that step, and their password alone could go on setting a factor up for
    whoever knew it, for ever. The key that signed in is that factor from then on. The sign-in itself is whole."""
    from app.core.active_factors import active_factors
    h, alice, auth, row, told = _an_offered_key(monkeypatch, second_factor_reset_at=datetime(2026, 11, 20))
    row.created_at = datetime(2026, 11, 3, 9, 30)
    assert active_factors(h.db, alice.id).owed_after_password is False
    status, body = h.sign_in(auth)
    assert status == 200 and "access_token" in body, body
    assert row.asked_after_password is True and alice.second_factor_reset_at is None
    assert active_factors(h.db, alice.id).owed_after_password is True
    assert ("action", "passkey_asked_changed") in h.audits
    ((title, change, more),) = told
    assert title == "A passkey is asked for after your password"
    # Which passkey, and since when it is there: the owner may never have made it.
    assert 'The passkey "Windows computer", added on 3 November 2026, was used to sign in' in change
    assert "Your password alone no longer signs you in." in change
    # Said to the owner who made it (a second way in, while this one is open), and to one who did not and may be
    # locked out by it: the way out is an administrator, or, in a vault that has none as here, whoever runs the server.
    advice = more["what_to_do"]
    assert "add an authenticator app, or a passkey on a security key or another device" in advice
    assert "while you are still signed in" in advice
    assert ("If you did not add it, tell the person who runs the server at once, even if you can no longer sign in."
            in advice)
    # Once: it is an ordinary passkey now.
    assert h.sign_in(auth, sign_count=2)[0] == 200 and len(told) == 1


def test_a_touch_that_checked_nobody_makes_the_factor_only_with_the_password_after_it(monkeypatch):
    """Where the vault does not ask the device to check the person, a touch without the check is held for the password.
    Whoever holds the device alone changes nothing. With the password after it the sign-in is whole: the passkey is
    the factor that was demanded, or the password alone would go on leading to a set-up, sign-in after sign-in.
    Mutations: made the factor while the sign-in is held; the held sign-in does not say which passkey it was."""
    from app.core import webauthn_settings
    from app.services import webauthn_service as ws
    h, alice, auth, row, told = _an_offered_key(monkeypatch, second_factor_reset_at=datetime(2026, 11, 20))
    monkeypatch.setattr(webauthn_settings, "policy", lambda: ws.PasskeyPolicy(require_uv=False))
    monkeypatch.setattr(webauthn_settings, "verification_required", lambda *a, **k: False, raising=False)
    status, body = h.sign_in(auth, flags=FLAG.UP)
    assert status == 200 and body["access_token"] is None and body["stage"] == "password", body
    assert row.asked_after_password is False and told == [] and alice.second_factor_reset_at is not None
    assert ("action", "passkey_asked_changed") not in h.audits
    _the_password_can_be_typed(monkeypatch)
    status, whole = _call_h(h.S, "POST", "/auth/login", {"username": "alice", "password": "pw"},
                            {"Authorization": f"Bearer {body['pre_auth_token']}"})
    assert status == 200 and _claims(whole["access_token"])["amr"] == ["hwk", "pwd"], whole
    assert row.asked_after_password is True and alice.second_factor_reset_at is None and len(told) == 1
    assert ("action", "passkey_asked_changed") in h.audits


def test_a_password_alone_makes_no_passkey_the_factor(monkeypatch):
    """The control: nothing of a passkey is in a sign-in that began at the form."""
    h, alice, auth, row, told = _an_offered_key(monkeypatch, demanded=False)
    _the_password_can_be_typed(monkeypatch)
    status, body = _call(h.S, "POST", "/auth/login", {"username": "alice", "password": "pw"})
    assert status == 200 and "access_token" in body, body
    assert row.asked_after_password is False and told == []


def test_sent_to_a_set_up_by_the_password_the_person_is_told_that_the_passkey_goes_in(monkeypatch):
    """Only after the password, which somebody else may have typed, is anything said of the account; and not where a
    passkey does not serve (the administration on demand) or is not the whole sign-in."""
    from app.core import admin_run
    from app.services import sign_in
    h, alice, auth, row, told = _an_offered_key(monkeypatch)

    def held(methods=("pwd",), **more):
        step = sign_in.begin_pending(h.db, sign_in.SignInResult(alice, list(methods), "203.0.113.9"), "second_factor",
                                     **{"enrollment_required": True, **more})
        return step.body.get("passkey_signs_in")
    assert held() is True
    assert held(methods=("idp",)) is None and held(enrollment_required=False) is None
    row.discoverable = False
    assert held() is None
    row.discoverable = True
    monkeypatch.setattr(admin_run, "code_always_asked", lambda: True)
    assert held() is None


@pytest.mark.parametrize("why", ["nothing is demanded", "an ordinary passkey", "a code is asked for already"])
def test_a_passkey_sign_in_changes_no_passkey_otherwise(monkeypatch, why):
    from app.core.models import SecondFactorEnrollment
    ordinary = why == "an ordinary passkey"
    h, alice, auth, row, told = _an_offered_key(monkeypatch, demanded=why != "nothing is demanded",
                                                asked=None if ordinary else False)
    if why == "a code is asked for already":
        h.db.rows_of(SecondFactorEnrollment).append(types.SimpleNamespace(
            id=uuid.uuid4(), user_id=alice.id, method="totp", status="active", created_at=datetime(2026, 11, 1),
            confirmed_at=datetime(2026, 11, 1)))
    status, body = h.sign_in(auth)
    assert status == 200 and "access_token" in body, body
    assert row.asked_after_password is (None if ordinary else False) and told == []
    assert ("action", "passkey_asked_changed") not in h.audits


def test_the_person_is_signed_in_whatever_becomes_of_the_passkeys_change(monkeypatch):
    h, alice, auth, row, told = _an_offered_key(monkeypatch)

    def busy(db, user, row):
        raise RuntimeError("the database did not answer")
    monkeypatch.setattr(h.S, "_demand_left_open_beside", busy)
    status, body = h.sign_in(auth)
    assert status == 200 and "access_token" in body, body
    assert row.asked_after_password is False and told == []


@pytest.mark.parametrize("discoverable, alone", [(False, False), (True, True), (None, True)])
def test_a_passkey_the_browser_said_is_not_discoverable_does_not_sign_in_alone(monkeypatch, discoverable, alone):
    """The setting promises that only a discoverable passkey signs in alone. The vault stored what the browser
    said of each key and never read it: the rule was the browser's, which offers no such key where no name is
    typed. Whoever holds a security key that is not discoverable, its PIN and its id can ask the authenticator for
    it directly and write the account into the user handle, which the signature does not cover. The server
    holds the rule now: such a key is asked for the password and serves as the second factor after it. A key
    the browser said nothing about is taken as it was offered."""
    alice = _user()
    h = Harness(monkeypatch, [alice])
    auth, row = h.enroll(alice)
    row.discoverable = discoverable
    status, body = h.sign_in(auth, username="alice")
    assert status == 200, body
    if alone:
        assert "access_token" in body and _claims(body["access_token"])["amr"] == ["hwk"]
    else:
        assert body["access_token"] is None and body["stage"] == "password" and body["second_factor_required"] is True
        assert body["username"] == "alice" and all(a[0] != "success" for a in h.audits)
    assert h.S._passkey_signs_in_alone(h.db, alice, row) is alone
    # A role the setting does not let in alone is not let in by a discoverable key either.
    monkeypatch.setattr(h.S, "_passkey_passwordless_allowed", lambda db, user: False)
    assert h.S._passkey_signs_in_alone(h.db, alice, row) is False


def test_an_administrator_always_adds_the_password(monkeypatch):
    root = _user("root", role="admin")
    h = Harness(monkeypatch, [root])
    auth, row = h.enroll(root)
    status, body = h.sign_in(auth, username="root")
    assert status == 200, body
    assert body["stage"] == "password" and body["second_factor_required"] is True and body["access_token"] is None
    assert body["username"] == "root"
    from app.core.models import PendingLogin
    (pending,) = h.db.rows_of(PendingLogin)
    assert pending.user_id == root.id
    assert h.audits == [] or all(a[0] != "success" for a in h.audits)
    # A wrong password at that stage counts against the account's lockouts like one typed at the form, and
    # against the pending login's own cap; the token is still usable until the cap.
    _the_password_can_be_typed(monkeypatch)
    headers = {"Authorization": f"Bearer {body['pre_auth_token']}"}
    status, wrong = _call_h(h.S, "POST", "/auth/login", {"username": "root", "password": "nope"}, headers)
    assert status == 401, wrong
    assert h.counted == ["root"] and pending.attempts == 1 and pending.consumed_at is None
    status, right = _call_h(h.S, "POST", "/auth/login", {"username": "root", "password": "pw"}, headers)
    assert status == 200 and "access_token" in right, right
    assert _claims(right["access_token"])["amr"] == ["hwk", "pwd"] and pending.consumed_at is not None


def _the_password_can_be_typed(monkeypatch):
    """Every account's password is "pw". The memory store has no advisory lock and no lockout rows: the lockouts' own
    writes are stand-ins, and the service counts a wrong password against the account all the same."""
    from app.core import security
    monkeypatch.setattr(security, "verify_password", lambda plain, hashed: plain == "pw" and hashed == "x")
    from app.services import auth_service as A
    monkeypatch.setattr(A, "verify_password", lambda plain, hashed: plain == "pw" and hashed == "x")
    from app.core import sign_in_lockout
    for name in ("take_turn", "end_administrators_open_locks", "clear_after_success"):
        monkeypatch.setattr(sign_in_lockout, name, lambda *a, **k: None)
    monkeypatch.setattr(sign_in_lockout, "release_expired", lambda *a, **k: 0)
    monkeypatch.setattr(sign_in_lockout, "phantom_attempt", lambda *a, **k: None)


def test_a_key_registered_at_another_address_is_refused_and_kept(monkeypatch):
    """The relying-party id is the public address's host: a key made at one address never signs in at another, and
    the rows stay (a host name change strands them until it is changed back; nothing is deleted)."""
    alice = _user()
    h = Harness(monkeypatch, [alice])
    auth, row = h.enroll(alice)
    from app.services import webauthn_service as ws
    monkeypatch.setattr(ws, "relying_party", lambda name: ws.RelyingParty(rp_id="other.example.test",
                                                                          origin="https://other.example.test", name="DockVault"))
    status, body = h.sign_in(auth, username="alice")
    assert status == 401 and "access_token" not in body, body
    assert h.failures and row.retired_at is None and h.db.rows_of(type(row)) == [row]
    monkeypatch.setattr(ws, "relying_party", lambda name: ws.RelyingParty(rp_id=RP_ID, origin=ORIGIN, name="DockVault"))
    status, body = h.sign_in(auth, username="alice", sign_count=2)
    assert status == 200 and "access_token" in body, body


def _call_h(S, method, path, body=None, headers=None):
    """The module's caller, with headers."""
    import json
    from _async_run import run_coroutine
    out = {}

    async def _drive():
        hdrs = [(b"content-type", b"application/json")]
        for k, v in (headers or {}).items():
            hdrs.append((k.lower().encode(), v.encode()))
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
                 "query_string": b"", "headers": hdrs, "client": ("203.0.113.9", 1234), "server": ("testserver", 80),
                 "scheme": "https"}
        payload = json.dumps(body).encode() if body is not None else b""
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


def test_an_auditor_and_a_key_without_user_verification_add_the_password(monkeypatch):
    alice = _user()
    h = Harness(monkeypatch, [alice], auditor=True)
    auth, row = h.enroll(alice)
    status, body = h.sign_in(auth, username="alice")
    assert status == 200 and body.get("stage") == "password", body
    bob = _user("bob")
    h2 = Harness(monkeypatch, [bob])
    auth2, row2 = h2.enroll(bob)
    # Without user verification the service refuses under the default policy (UV required); with the policy
    # relaxed the key is one possession factor and the password follows.
    status, body = h2.sign_in(auth2, username="bob", flags=FLAG.UP)
    assert status == 401
    from app.services import webauthn_service as ws
    monkeypatch.setattr(h2.S, "_passkey_policy", lambda db: ws.PasskeyPolicy(require_uv=False))
    status, body = h2.sign_in(auth2, username="bob", flags=FLAG.UP, sign_count=2)
    assert status == 200 and body.get("stage") == "password", body


# --------------------------------------------------------------------------- refusals

def test_an_unknown_key_is_refused_counted_against_the_address_and_never_names_an_account(monkeypatch):
    alice = _user()
    h = Harness(monkeypatch, [alice])
    auth, row = h.enroll(alice)
    stranger = SoftAuthenticator()
    stranger.user_handle = alice.id.bytes
    status, body = h.sign_in(stranger)
    assert status == 401 and body["detail"] == "That passkey was not accepted."
    assert h.failures == [("", "unknown passkey", "passkey")] and h.counted == []
    assert h.monitor == [("", "203.0.113.9", "unknown passkey")]
    # A spent or made-up challenge: the same refusal, before any key is read.
    status, body = _call(h.S, "POST", "/auth/passkeys/sign-in/verify", {"challenge_id": "0" * 32, "credential": {}})
    assert status == 401 and h.failures[-1][1] == "passkey challenge unknown or expired"


def test_a_known_keys_failure_counts_against_its_account(monkeypatch):
    alice, bob = _user(), _user("bob")
    h = Harness(monkeypatch, [alice, bob])
    auth, row = h.enroll(alice, sign_count=5)
    # Replay: a counter that did not move on a device-bound key.
    status, body = h.sign_in(auth, username="alice", sign_count=5)
    assert status == 401
    assert h.failures == [("alice", "passkey refused: sign_count_regressed", "passkey")] and h.counted == ["alice"]
    assert row.sign_count == 5 and row.last_used_at is None
    bauth, brow = h.enroll(bob)
    # A discoverable sign-in whose user handle names someone else.
    status, body = h.options()
    credential = auth.get_assertion(body["options"], ORIGIN, sign_count=10, user_handle_override=bob.id.bytes)
    status, out = _call(h.S, "POST", "/auth/passkeys/sign-in/verify", {"challenge_id": body["challenge_id"], "credential": credential})
    assert status == 401 and h.failures[-1][1] == "passkey refused: user_handle_mismatch"
    # The wrong origin.
    status, body = h.sign_in(auth, username="alice", sign_count=11, origin="https://evil.example.test")
    assert status == 401 and h.failures[-1][1] == "passkey refused: origin_mismatch"
    assert h.counted == ["alice"] * 3


def test_a_lockout_in_force_refuses_before_the_signature_is_read(monkeypatch):
    from app.core.sign_in_lockout import Lock
    alice = _user()
    h = Harness(monkeypatch, [alice], lock=Lock("address", datetime(2999, 1, 1), "203.0.113.0/24"))
    auth, row = h.enroll(alice)
    status, body = h.sign_in(auth, username="alice")
    assert status == 403 and "network address" in body["detail"]
    assert h.failures == [] and row.last_used_at is None


def test_an_inactive_account_is_refused_by_the_pipeline_after_the_proof(monkeypatch):
    alice = _user(is_active=False)
    h = Harness(monkeypatch, [alice])
    auth, row = h.enroll(alice)
    status, body = h.sign_in(auth, username="alice")
    assert status == 401
    from app.core.models import ActiveSession
    assert h.db.rows_of(ActiveSession) == []


def test_a_refusal_that_the_sign_in_must_come_through_a_provider_counts_nothing(monkeypatch):
    """When the pipeline refuses the account because it signs in only through its provider, the passkey's proof was
    good: the key keeps its counter and flags, the throttle gives the attempt back, no failure is recorded here (the
    pipeline writes the one row), no session is made, and the 403 carries the pipeline's message."""
    from app.services import auth_service as A
    from app.services import sign_in as s
    alice = _user()
    h = Harness(monkeypatch, [alice])
    auth, row = h.enroll(alice, backup_eligible=True)
    given_back = []
    monkeypatch.setattr(A.AuthService, "_give_back", classmethod(lambda cls, throttle: given_back.append(throttle)))
    message = "Your organisation signs this account in through Contoso."

    def provider_only(db, result):
        raise s.ProviderOnly(message)
    monkeypatch.setattr(s, "finish", provider_only)
    row.backup_state = False                                   # the key has been backed up since it was registered
    commits = h.db.log.count(("commit",))
    status, body = h.sign_in(auth, username="alice", sign_count=4, flags=FLAG.UP | FLAG.UV | FLAG.BE | FLAG.BS)
    assert status == 403 and body["detail"] == message, body
    assert row.sign_count == 4 and row.backup_state is True and row.last_used_at is None
    assert h.db.log.count(("commit",)) > commits             # kept, not left to be rolled back
    assert len(given_back) == 1 and h.failures == []
    from app.core.models import ActiveSession
    assert h.db.rows_of(ActiveSession) == []


def test_any_other_refusal_of_the_pipeline_keeps_its_count(monkeypatch):
    """Only the provider-only refusal gives the attempt back: an inactive account, a missing first proof or any other
    refusal of the pipeline stays counted, and the key's counter is not moved by it."""
    from fastapi import HTTPException
    from app.services import auth_service as A
    from app.services import sign_in as s
    alice = _user()
    h = Harness(monkeypatch, [alice])
    auth, row = h.enroll(alice)
    given_back = []
    monkeypatch.setattr(A.AuthService, "_give_back", classmethod(lambda cls, throttle: given_back.append(throttle)))
    monkeypatch.setattr(s, "finish", lambda db, result: (_ for _ in ()).throw(
        HTTPException(status_code=401, detail="This sign-in cannot be completed; start again.")))
    status, body = h.sign_in(auth, username="alice", sign_count=6)
    assert status == 401 and given_back == [] and row.sign_count == 0


def test_without_a_public_address_the_routes_say_so_and_the_policy_hides_the_button(monkeypatch):
    alice = _user()
    h = Harness(monkeypatch, [alice])
    from app.services import webauthn_service as ws
    monkeypatch.setattr(ws, "relying_party", lambda name: None)
    status, body = h.options("alice")
    assert status == 409
    assert h.S._sign_in_methods(h.db)["passkeys"] is False
    monkeypatch.setattr(ws, "relying_party", lambda name: ws.RelyingParty(rp_id=RP_ID, origin=ORIGIN, name="x"))
    assert h.S._sign_in_methods(h.db)["passkeys"] is True
    # Where they work: the configured address as a browser writes an origin, or none; never a request's own.
    import app.core.public_url as public_url
    monkeypatch.setattr(public_url, "link_base", lambda: "https://Vault.Example.test:443")
    assert h.S._sign_in_methods(h.db)["origin"] == "https://vault.example.test"
    monkeypatch.setattr(public_url, "link_base", lambda: "http://vault.lan:8080")       # plain http: not for sign-in
    assert h.S._sign_in_methods(h.db)["origin"] is None
    monkeypatch.setattr(public_url, "link_base", lambda: "")
    assert h.S._sign_in_methods(h.db)["origin"] is None
    assert set(h.S._sign_in_methods(h.db)) == {"password", "passkeys", "providers", "origin"}


def test_the_challenge_limiter_and_the_store_fail_closed(monkeypatch):
    alice = _user()
    h = Harness(monkeypatch, [alice])
    from app.core.rate_limiter import rate_limiter, RateLimiterUnavailable
    # Only the challenge limiter answers "no": the middleware's own calls (other prefixes) stay open.
    monkeypatch.setattr(rate_limiter, "check_rate_limit", lambda *a, **kw: (
        (False, 0, time.time() + 30) if kw.get("prefix") == "passkey_challenge" else (True, 1, 0)))
    status, body = h.options("alice")
    assert status == 429
    def _down(*a, **kw):
        if kw.get("prefix") == "passkey_challenge":
            raise RateLimiterUnavailable("no redis")
        return (True, 1, 0)
    monkeypatch.setattr(rate_limiter, "check_rate_limit", _down)
    assert h.options("alice")[0] == 503
    monkeypatch.setattr(rate_limiter, "check_rate_limit", lambda *a, **kw: (True, 1, 0))
    from app.core import webauthn_challenges as wc
    def _no_store(redis):
        raise wc.Unavailable("down")
    monkeypatch.setattr(wc, "_redis", lambda redis: types.SimpleNamespace(set=_no_store, getdel=_no_store))
    assert h.options("alice")[0] == 503
    assert _call(h.S, "POST", "/auth/passkeys/sign-in/verify", {"challenge_id": "0" * 32, "credential": {}})[0] == 503
