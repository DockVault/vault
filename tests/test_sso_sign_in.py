"""Single sign-on through the routes (app/api/sso_router.py, app/services/sso_sign_in.py), against a provider
stood in by a local signer behind the OpenID Connect client's fetch: the start and its state, the callback for a
known identity (a one-time code the finish route turns into a session with the provider on the token and the
provider's auth_time), every refusal at the callback (unknown state, another provider, the provider's error, a
missing or wrong issuer parameter, no account, a disabled or locked account, another issuer or tenant, a bad
token), a link that only the tab and session that started it can claim (the login-CSRF case), an unlink and its
guards, and a test sign-in claimed by the administrator's tab. Offline: fake stores, the records observed."""
import hashlib
import json
import time
import types
import uuid
from datetime import datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env
from _memory_db import MemoryDB
from test_oidc_client import CLIENT, ISSUER, Signer
from test_sso_state import FakeRedis

pytestmark = pytest.mark.unit

BASE = "https://vault.example.test"


def _api():
    set_bare_api_env()
    import app.api.api_server as S
    return S


class DB(MemoryDB):
    """The memory store with rows filed on add, and a rollback that takes back what was added since the last
    commit (as the database would), so a refused resolution leaves no account behind in a test either."""

    def __init__(self, tables=None):
        super().__init__(tables)
        self._uncommitted = []

    def add(self, obj):
        super().add(obj)
        self.rows_of(type(obj)).append(obj)
        self._uncommitted.append(obj)

    def commit(self):
        super().commit()
        self._uncommitted = []

    def rollback(self):
        super().rollback()
        for obj in self._uncommitted:
            rows = self.rows_of(type(obj))
            if obj in rows:
                rows.remove(obj)
        self._uncommitted = []

    def expire(self, obj, attrs=None):
        pass

    def execute(self, stmt):
        """The two association-table statements the sign-in writes (department memberships), applied to the users'
        ``groups`` lists as a refresh would show them, and logged; anything else is not modelled."""
        from sqlalchemy.sql.dml import Delete, Insert
        from app.core.models import Group, User, user_groups
        rows = self.rows_of(user_groups)
        if isinstance(stmt, Insert) and stmt.table is user_groups:
            params = stmt.compile().params
            self.log.append(("execute", "insert user_groups", params["user_id"], params["group_id"]))
            if any(r.user_id == params["user_id"] and r.group_id == params["group_id"] for r in rows):
                return types.SimpleNamespace(rowcount=0)
            rows.append(types.SimpleNamespace(**params))
            user = next((u for u in self.rows_of(User) if u.id == params["user_id"]), None)
            group = next((g for g in self.rows_of(Group) if g.id == params["group_id"]), None)
            if user is not None and group is not None and group not in user.groups:
                user.groups.append(group)
            return types.SimpleNamespace(rowcount=1)
        if isinstance(stmt, Delete) and stmt.table is user_groups:
            gone = [r for r in rows if self.truth(stmt.whereclause, r) is True]
            for r in gone:
                rows.remove(r)
                user = next((u for u in self.rows_of(User) if u.id == r.user_id), None)
                if user is not None:
                    user.groups[:] = [g for g in user.groups if g.id != r.group_id]
            self.log.append(("execute", "delete user_groups", len(gone)))
            return types.SimpleNamespace(rowcount=len(gone))
        raise AssertionError(f"the test store does not model {stmt!r}")


def _call(S, method, url, body=None, headers=None):
    out = {}
    path, _, query = url.partition("?")

    async def _drive():
        hdrs = [(b"content-type", b"application/json")]
        for k, v in (headers or {}).items():
            hdrs.append((k.lower().encode(), v.encode()))
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
                 "query_string": query.encode(), "headers": hdrs, "client": ("203.0.113.9", 1234),
                 "server": ("testserver", 80), "scheme": "https"}
        payload = json.dumps(body).encode() if body is not None else b""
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
        raw = b"".join(chunks)
        try:
            out["body"] = json.loads(raw or b"null")
        except ValueError:
            out["body"] = raw.decode("utf-8", "replace")

    run_coroutine(_drive(), timeout=30)
    return out["status"], out["body"], out.get("headers", {})


def _user(username="alice", role="user", **extra):
    from app.core.models import RoleEnum
    now = datetime.utcnow()
    fields = dict(id=uuid.uuid4(), username=username, email=f"{username}@example.test", role=RoleEnum(role), is_active=True,
                  is_locked=False, locked_until=None, password_hash="x", second_factor_reset_at=None, created_at=now,
                  last_login=None, sftp_enabled=True, sftp_password_auth=True, storage_quota_bytes=None, groups=[],
                  failed_login_attempts=0, sso_only=False, _is_temp_session=False, sessions_ended=0,
                  had_a_password_at=None, created_by=None, made_as=None,
                  email_confirmed_at=now)          # an address an administrator set, unless the test says otherwise
    fields.update(extra)
    if "email_confirmed_for" not in fields:          # the mark is for the address the account is made with
        from app.core import email_confirmation
        fields["email_confirmed_for"] = (email_confirmation.mark_for(fields["email"])
                                         if fields.get("email") and fields.get("email_confirmed_at") else None)
    return types.SimpleNamespace(**fields)


def _provider(**extra):
    fields = dict(id=uuid.uuid4(), kind="oidc", state="enabled", name="contoso", label="Sign in with Contoso", icon="generic",
                  sort_order=0, show_on_sign_in=True, issuer=ISSUER, discovery_url=None, private_network=False,
                  client_id=CLIENT, client_secret_enc="enc", token_auth="client_secret_basic",
                  scopes="openid profile email", claims=None, policy=None, last_test=None)
    fields.update(extra)
    return types.SimpleNamespace(**fields)


# A provider whose unlink is one step: it only pauses keys when a person stops signing in there. Where a provider
# closes the account's other ways in then, the owner's unlink asks for a fresh sign-in through it
# (tests/test_sso_unlink_asks_the_provider.py); the tests of the unlink's other rules use this one.
ONE_STEP = {"sso_lapse_ends_sign_in": False}


def _identity(user, provider, subject="subject-1", **extra):
    fields = dict(id=uuid.uuid4(), user_id=user.id, provider_id=provider.id, issuer=ISSUER, subject=subject,
                  subject_source="oidc:sub", tenant_id=None, email_at_link=None, display_name=None,
                  linked_at=datetime.utcnow(), linked_by="self", last_sign_in_at=None)
    fields.update(extra)
    return types.SimpleNamespace(**fields)


def _claims(token):
    import base64
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _h(text):
    return hashlib.sha256(text.encode()).hexdigest()


class Harness:
    def __init__(self, monkeypatch, users, providers, identities=(), invitations=()):
        from app.core import rate_limiter as R
        from app.core import sign_in_codes, sign_in_lockout, sso_state
        from app.core.database import get_db
        from app.core.models import (AccountInvitation, ActiveSession, AdminGrant, AuditorGrant, CredentialChange,
                                     ExternalIdentity, Group, PendingLogin, SecondFactorAction, SecondFactorEnrollment,
                                     SsoAdminRequest, SsoGroupMapping, SsoProvider, SystemSetting, User)
        from app.api import sso_router
        from app.api.user_management_api import get_current_user as umg, require_interactive_admin as uma
        from app.services import oidc_client as oc
        self.S = S = _api()
        self.signer = Signer()
        self.redis = FakeRedis()
        # The store has been up since long before these sign-ins began: its memory of the providers' logouts
        # covers them (a store emptied while a sign-in is under way is its own case, in test_sso_sessions.py).
        self.redis.set(sso_state.LOGGED_OUT_REACH_KEY, "0.0")
        self.providers = list(providers)
        self.db = DB({User: list(users), SsoProvider: self.providers, ExternalIdentity: list(identities), PendingLogin: [],
                      ActiveSession: [], SystemSetting: [], SecondFactorEnrollment: [], SecondFactorAction: [],
                      AccountInvitation: list(invitations), SsoGroupMapping: [], SsoAdminRequest: [], Group: [],
                      AdminGrant: [], CredentialChange: [], AuditorGrant: []})
        self.current_user = users[0] if users else None
        monkeypatch.setitem(S.app.dependency_overrides, get_db, lambda: self.db)
        monkeypatch.setitem(S.app.dependency_overrides, umg, lambda: self.current_user)
        monkeypatch.setitem(S.app.dependency_overrides, uma, lambda: self.current_user)
        monkeypatch.setattr(sso_state, "_redis", lambda redis: self.redis)
        monkeypatch.setattr(sign_in_codes, "_redis", lambda redis: self.redis)
        import app.core.security as security
        monkeypatch.setattr(security, "decrypt_secret_strict", lambda v, purpose, **kw: "s3cret")
        import app.core.public_url as public_url
        monkeypatch.setattr(public_url, "public_base_url", lambda: BASE)
        monkeypatch.setattr(oc, "_resolve", lambda host: ["8.8.8.8"])
        monkeypatch.setattr(oc, "_DEFAULT_CACHE", oc.Cache())
        # The provider: discovery and keys from the signer; the token endpoint answers what the test arranged.
        self.discovery_overrides = {"authorization_response_iss_parameter_supported": False}
        self.token_calls, self.claims_override, self.nonce = [], {}, None
        self.token_answer = None

        def fetch(url, method="GET", data=None, headers=None, **kw):
            if url.endswith("openid-configuration"):
                return self.signer.discovery(**self.discovery_overrides)
            if url.endswith("/certs"):
                return self.signer.jwks()
            if url.endswith("/token"):
                self.token_calls.append((data, headers))
                if self.token_answer is not None:
                    return self.token_answer
                return {"token_type": "Bearer", "id_token": self.id_token(), "access_token": "at"}
            raise AssertionError(url)
        monkeypatch.setattr(oc, "fetch_json", fetch)
        self.provider_fetch = fetch
        # The vault's own machinery, observed.
        monkeypatch.setattr(S, "_login_second_factor_in_effect", lambda db, user: False)
        monkeypatch.setattr(S, "_second_factor_effective", lambda db, user: {"state": "optional", "in_effect": False,
                                                                                "required": False})
        monkeypatch.setattr(sign_in_lockout, "lock_in_force", lambda db, user_id, address, **kw: None)
        self.audits, self.notices, self.emails, self.step_ups = [], [], [], []
        self.signed_in_through = []        # what each recorded sign-in says of the provider it came through
        self.audit_who = []                # (action, the username a row is recorded under, or None)

        class _Audit:
            def __init__(_self, db):
                pass

            def log_login_success(_self, user, ip, is_temporary=False, methods=None, **through):
                self.audits.append(("login_success", user.username, list(methods or [])))
                self.signed_in_through.append(through)

            def log_login_failure(_self, username, ip, reason, **kw):
                self.audits.append(("login_failure", username, reason))
                return None

            def log_action(_self, **kw):
                self.audits.append((kw.get("action"), kw.get("status"), dict(kw.get("details") or {})))
                self.audit_who.append((kw.get("action"), getattr(kw.get("user"), "username", None)))

            def build_row(_self, **kw):
                self.audits.append((kw.get("action"), kw.get("status"), dict(kw.get("details") or {})))
                self.audit_who.append((kw.get("action"), getattr(kw.get("user"), "username", None)))
                return types.SimpleNamespace(**kw)
        import app.services.audit_logger as al
        monkeypatch.setattr(al, "AuditLogger", _Audit)
        monkeypatch.setattr(S, "AuditLogger", _Audit)
        monkeypatch.setattr(S, "_fire_offloop", lambda fn, *a, **kw: None)
        monkeypatch.setattr(S, "_fire_action_email", lambda db, key, *, email, username=None, action_context=None: (
            self.emails.append((key, email, action_context))))
        self.notice_bodies = []            # the same notices with what they say: (ids, title, body)
        monkeypatch.setattr(S, "_notify_users", lambda ids, ntype, title=None, body=None, target=None, dedup_prefix=None,
                            once=False: (
            self.notice_bodies.append((list(ids), title, body)) or self.notices.append((list(ids), title)) or list(ids)))
        monkeypatch.setattr(S, "_enforce_step_up", lambda db, user, request, action: self.step_ups.append(action))
        self.session_hash = "sess-hash"
        monkeypatch.setattr(S, "_current_session_hash", lambda request: self.session_hash)
        self.session_claims = {"amr": ["pwd"], "mfa_at": int(time.time())}
        monkeypatch.setattr(sso_router, "_session_claims", lambda request: dict(self.session_claims))
        from app.core.rate_limiter import rate_limiter
        self.limiter = []
        monkeypatch.setattr(rate_limiter, "check_rate_limit", lambda *a, **kw: (self.limiter.append(kw.get("prefix")) or (True, 1, 0)))
        R._cb_record_failure(time.time())

    def id_token(self, **overrides):
        now = time.time()
        claims = {"iss": ISSUER, "sub": "subject-1", "aud": CLIENT, "exp": now + 300, "iat": now - 5, "nonce": self.nonce,
                  "auth_time": int(now) - 10, "email": "alice@example.test", "email_verified": True, "name": "Alice Example"}
        claims.update(self.claims_override)
        claims.update(overrides)
        return self.signer.token({k: v for k, v in claims.items() if v is not ...})

    def start(self, provider, verifier="tab-verifier", **body):
        payload = {"verifier_hash": _h(verifier), **body}
        status, out, headers = _call(self.S, "POST", f"/auth/sso/{provider.id}/start", payload, self.sent())
        self.keep(headers)
        return status, out

    # The browser of the harness: it keeps the cookies the vault sets and sends them back.
    def sent(self, **more):
        kept = getattr(self, "cookies", {})
        return {**({"Cookie": "; ".join(f"{name}={value}" for name, value in kept.items())} if kept else {}), **more}

    def bound(self, provider):
        """The hash of what this browser holds after a sign-in it started, for a state made without the route."""
        from app.core import sign_in_browser
        assert self.start(provider)[0] == 200
        (value,) = self.cookies.values()
        return sign_in_browser._hash(value)

    def keep(self, headers):
        name, _, value = headers.get("set-cookie", "").partition(";")[0].partition("=")
        if name:
            self.cookies = {**getattr(self, "cookies", {}), name: value}

    def start_link(self, provider, verifier="link-tab"):
        return _call(self.S, "POST", f"/users/me/identities/{provider.id}/start", {"verifier_hash": _h(verifier)})[:2]

    def state_of(self, url):
        q = parse_qs(urlsplit(url).query)
        state = q["state"][0]
        record = json.loads(self.redis.rows["sso:state:" + state])
        self.nonce = record["nonce"]
        return state, record

    def callback(self, provider, state, code="c0de", **params):
        query = "&".join(f"{k}={v}" for k, v in {"state": state, "code": code, **params}.items() if v is not None)
        status, body, headers = _call(self.S, "GET", f"/auth/sso/{provider.id}/callback?{query}", headers=self.sent())
        return status, headers.get("location", ""), body

    def finish(self, location, verifier="tab-verifier"):
        code = parse_qs(location.split("#", 1)[1])["sso"][0]
        sent = self.sent(**{"X-DV-Client": "page"})
        status, body, headers = _call(self.S, "POST", "/auth/finish", {"code": code, "verifier": verifier}, sent)
        name, _, token = headers.get("set-cookie", "").partition(";")[0].partition("=")
        if "dv_session" in name and isinstance(body, dict):
            assert "access_token" not in body         # the session is in the browser's cookie, never in the body
            body = {**body, "access_token": token}    # for the tests that read what the session holds
        return status, body

    def finish_link(self, location, verifier="link-tab"):
        code = parse_qs(location.split("#", 1)[1])["sso-linked"][0]
        status, body, _ = _call(self.S, "POST", "/users/me/identities/finish", {"code": code, "verifier": verifier})
        return status, body

    def finish_test(self, provider, location, verifier="test-tab"):
        code = parse_qs(location.split("#", 1)[1])["sso-test"][0]
        status, body, _ = _call(self.S, "POST", f"/admin/sso/providers/{provider.id}/test/finish",
                                {"code": code, "verifier": verifier})
        return status, body

    def identities(self):
        from app.core.models import ExternalIdentity
        return self.db.rows_of(ExternalIdentity)


# --------------------------------------------------------------------------- the start

def test_the_start_answers_the_authorization_url_and_keeps_the_state(monkeypatch):
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p])
    status, out = h.start(p, return_to="#profile")
    assert status == 200, out
    url = out["authorization_url"]
    parts = urlsplit(url)
    q = parse_qs(parts.query)
    assert parts.scheme == "https" and parts.path.endswith("/auth")
    assert q["client_id"] == [CLIENT] and q["redirect_uri"] == [f"{BASE}/auth/sso/{p.id}/callback"]
    assert q["response_type"] == ["code"] and q["code_challenge_method"] == ["S256"] and q["scope"] == ["openid profile email"]
    state, record = h.state_of(url)
    assert q["nonce"] == [record["nonce"]] and record["purpose"] == "sign_in" and record["return_to"] == "#profile"
    assert record["verifier_hash"] == _h("tab-verifier") and record["provider_id"] == str(p.id)
    assert out["expires_in"] == 600 and "s3cret" not in url
    assert "sso_start" in h.limiter
    # A return address off the list falls back to the default; one proof, exactly one, is needed.
    status, out = h.start(p, return_to="https://evil.example/")
    assert status == 200 and h.state_of(out["authorization_url"])[1]["return_to"] == "#vaults"
    assert _call(h.S, "POST", f"/auth/sso/{p.id}/start", {})[0] == 400
    assert _call(h.S, "POST", f"/auth/sso/{p.id}/start", {"verifier_hash": "zz"})[0] == 422
    assert _call(h.S, "POST", f"/auth/sso/{p.id}/start", {"verifier_hash": _h("x"), "code_challenge": "a" * 43})[0] == 400
    # The desktop app's PKCE start is its own purpose.
    status, out, _ = _call(h.S, "POST", f"/auth/sso/{p.id}/start", {"code_challenge": "a" * 43})
    assert status == 200 and h.state_of(out["authorization_url"])[1]["purpose"] == "app"


def test_a_start_is_refused_for_an_unknown_draft_disabled_or_unconfigured_provider(monkeypatch):
    alice = _user()
    draft, off = _provider(state="draft"), _provider(state="disabled", name="off")
    saml, bare = _provider(kind="saml", name="s"), _provider(name="bare", client_secret_enc=None)
    h = Harness(monkeypatch, [alice], [draft, off, saml, bare])
    assert h.start(_provider())[0] == 404
    for p in (draft, off, saml, bare):
        status, out = h.start(p)
        assert status == 404 and out["detail"]["reason"] == "provider_disabled", (p.name, out)
    assert not [key for key in h.redis.rows if key.startswith("sso:state:")]      # no state was made


# --------------------------------------------------------------------------- the callback: a sign-in

def test_a_known_identity_signs_in_through_a_one_time_code(monkeypatch):
    alice, p = _user(), _provider()
    identity = _identity(alice, p)
    h = Harness(monkeypatch, [alice], [p], identities=[identity])
    status, out = h.start(p, return_to="#notes")
    state, record = h.state_of(out["authorization_url"])
    provider_auth_time = int(time.time()) - 3 * 86400          # the provider's own session is three days old
    h.claims_override = {"auth_time": provider_auth_time}
    status, location, _ = h.callback(p, state, iss=ISSUER)
    assert status == 302 and location.startswith("/#sso=") and "return_to=notes" in location, location
    # The code exchange carried the PKCE verifier and the client's secret, basic style.
    (data, headers), = h.token_calls
    form = parse_qs(data.decode())
    assert form["code"] == ["c0de"] and form["code_verifier"] == [record["code_verifier"]]
    assert form["redirect_uri"] == [f"{BASE}/auth/sso/{p.id}/callback"] and headers["Authorization"].startswith("Basic ")
    # The state is spent, and nothing is stamped on the identity until the code is redeemed.
    assert h.callback(p, state)[1] == "/#sso-error=state_unknown" and identity.last_sign_in_at is None
    # The web app redeems the code with the tab's verifier: a session with the provider on the token, no password.
    # Its time is when the sign-in completed here (what the renewal limit counts from), never the provider's.
    status, body = h.finish(location)
    assert status == 200, body
    claims = _claims(body["access_token"])
    assert claims["idp"] == str(p.id) and claims["amr"] == [] and "mfa_at" not in claims and claims["sub"] == str(alice.id)
    assert abs(int(claims["auth_time"]) - time.time()) <= 60 and "idp_auth_time" not in claims
    assert ("login_success", "alice", []) in h.audits and identity.last_sign_in_at is not None
    # The record of the sign-in names the provider it came through, and that its second factor did not count.
    assert h.signed_in_through == [{"provider_id": str(p.id), "provider_mfa": False}]
    # The code is spent too.
    assert h.finish(location)[0] == 401


def test_a_wrong_tab_verifier_cannot_redeem_the_code(monkeypatch):
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state)
    assert location.startswith("/#sso=")
    assert h.finish(location, verifier="stolen-tab")[0] == 401
    assert all(a[0] != "login_success" for a in h.audits)


@pytest.mark.parametrize("arrange,reason", [
    ("unknown_state", "state_unknown"),
    ("other_provider", "provider_mix_up"),
    ("error", "provider_error"),
    ("no_code", "provider_error"),
    ("iss_wrong", "issuer_mismatch"),
    ("iss_required", "issuer_mismatch"),
    ("no_identity", "no_account"),
    ("other_issuer", "no_account"),
    ("other_tenant", "no_account"),
    ("other_provider_identity", "no_account"),
    ("inactive", "account_disabled"),
    ("locked", "account_disabled"),
    ("bad_nonce", "nonce_mismatch"),
    ("token_error", "provider_error"),
    ("disabled_meanwhile", "provider_disabled"),
])
def test_every_callback_refusal_is_a_reason_in_the_fragment_with_no_consequence_for_any_account(monkeypatch, arrange, reason):
    alice, p, other = _user(), _provider(), _provider(name="other")
    identities = [_identity(alice, p)]
    if arrange == "no_identity":
        identities = []
    elif arrange == "other_issuer":
        identities = [_identity(alice, p, issuer="https://other-issuer.example.com")]
    elif arrange == "other_tenant":
        identities = [_identity(alice, p, tenant_id="tenant-1")]
    elif arrange == "other_provider_identity":
        identities = [_identity(alice, other)]            # the same subject, linked on another provider
    if arrange == "inactive":
        alice.is_active = False
    if arrange == "locked":
        alice.is_locked, alice.locked_until = True, None
    h = Harness(monkeypatch, [alice], [p, other], identities=identities)
    if arrange == "iss_required":
        h.discovery_overrides = {"authorization_response_iss_parameter_supported": True}
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    kwargs, target, code = {}, p, "c0de"
    if arrange == "unknown_state":
        state = "A" * 43
    elif arrange == "other_provider":
        target = other
    elif arrange == "error":
        kwargs, code = {"error": "access_denied", "error_description": "secret%20stuff"}, None
    elif arrange == "no_code":
        code = None
    elif arrange == "iss_wrong":
        kwargs = {"iss": "https://evil.example.com"}
    elif arrange == "other_tenant":
        h.claims_override = {"tid": "tenant-2"}
    elif arrange == "bad_nonce":
        h.claims_override = {"nonce": "other"}
    elif arrange == "token_error":
        h.token_answer = {"error": "invalid_grant", "error_description": "secret stuff"}
    elif arrange == "disabled_meanwhile":
        p.state = "disabled"
    status, location, body = h.callback(target, state, code=code, **kwargs)
    assert status == 302 and location == f"/#sso-error={reason}", (location, body)
    assert "secret" not in location
    # Refused and (an unknown state apart: a public hit is only logged) recorded; nothing else: no session, no
    # code, no identity, no change to the account.
    if arrange != "unknown_state":
        assert any(a[0] == "sso_sign_in_refused" and a[1] == "failure" and a[2].get("reason") == reason for a in h.audits), h.audits
    else:
        assert all(a[0] != "sso_sign_in_refused" for a in h.audits)
    assert all(a[0] != "login_success" for a in h.audits)
    assert not [k for k in h.redis.rows if k.startswith("signin:code:") or k.startswith("sso:handover:")]
    assert alice.is_active is (arrange != "inactive") and len(h.identities()) == len(identities)


def test_an_identity_linked_before_the_provider_named_a_tenant_learns_it(monkeypatch):
    alice, p = _user(), _provider()
    identity = _identity(alice, p)
    h = Harness(monkeypatch, [alice], [p], identities=[identity])
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    h.claims_override = {"tid": "tenant-9"}
    status, location, _ = h.callback(p, state)
    assert location.startswith("/#sso=") and identity.tenant_id == "tenant-9"
    # Pinned from now on: another tenant does not match.
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    h.claims_override = {"tid": "tenant-10"}
    assert h.callback(p, state)[1] == "/#sso-error=no_account"


def test_a_provider_auth_time_the_platform_cannot_place_is_not_a_crash(monkeypatch):
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    for odd in (-5, True, "yesterday"):
        status, out = h.start(p)
        state, _ = h.state_of(out["authorization_url"])
        h.claims_override = {"auth_time": odd}
        status, location, _ = h.callback(p, state)
        assert status == 302 and location.startswith("/#sso="), (odd, location)
        assert h.finish(location)[0] == 200
    # A number too large to place is not "no time": it lies further ahead than any clock, and is refused as one.
    for ahead in (2 ** 33, 10 ** 11, 2 ** 40):
        status, out = h.start(p)
        state, _ = h.state_of(out["authorization_url"])
        h.claims_override = {"auth_time": ahead}
        assert h.callback(p, state)[1] == "/#sso-error=provider_clock_ahead", ahead


# --------------------------------------------------------------------------- linking

def test_a_link_is_claimed_only_by_the_tab_and_session_that_started_it(monkeypatch):
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p])
    status, out = h.start_link(p, verifier="link-tab")
    assert status == 200, out
    assert h.step_ups == ["account.second_factor"]
    state, record = h.state_of(out["authorization_url"])
    assert record["purpose"] == "link" and record["user_id"] == str(alice.id) and record["session_hash"] == "sess-hash"
    assert record["verifier_hash"] == _h("link-tab")
    status, location, _ = h.callback(p, state)
    assert location.startswith("/#sso-linked="), location
    # The callback linked nothing: the identity waits under a code.
    assert h.identities() == [] and all(a[0] != "sso_identity_linked" for a in h.audits)
    # Another tab's verifier, another session, another account: refused, and the code is spent by the first try.
    status, body = h.finish_link(location, verifier="other-tab")
    # Refused as a matter of this code, with its reason, and never as 401: the page takes a 401 for the end of
    # its session and would sign out a person who is signed in.
    assert status == 409 and body["detail"] == {
        "reason": "code_refused",
        "message": "This did not come back to the tab and session that started it. Start again."}, body
    assert h.identities() == []
    status, location2, _ = h.callback(p, h.state_of(h.start_link(p)[1]["authorization_url"])[0])
    h.session_hash = "another-session"
    assert h.finish_link(location2)[0] == 409
    h.session_hash = "sess-hash"
    status, location3, _ = h.callback(p, h.state_of(h.start_link(p)[1]["authorization_url"])[0])
    h.current_user = _user("mallory")
    h.db.rows_of(type(alice)).append(h.current_user)
    assert h.finish_link(location3)[0] == 409 and h.identities() == []
    h.current_user = alice
    # The right tab and session: linked, told, listed; the code is spent.
    status, location4, _ = h.callback(p, h.state_of(h.start_link(p)[1]["authorization_url"])[0])
    status, body = h.finish_link(location4)
    assert status == 200 and body["linked"] is True, body
    (identity,) = h.identities()
    assert identity.user_id == alice.id and identity.subject == "subject-1" and identity.linked_by == "self"
    assert identity.email_at_link == "alice@example.test" and identity.display_name == "Alice Example"
    assert any(a[0] == "sso_identity_linked" for a in h.audits)
    assert h.notices[-1][1] == "A sign-in method was added to your account" and h.emails[-1][0] == "sign_in_method_changed"
    assert h.finish_link(location4)[0] == 409
    status, out, _ = _call(h.S, "GET", "/users/me/identities")
    assert status == 200 and out["identities"][0]["provider"] == "Sign in with Contoso"
    # The same provider again: already linked; and the identity now signs the person in.
    assert h.start_link(p)[0] == 409
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    assert h.callback(p, state)[1].startswith("/#sso=")


def test_login_csrf_through_the_link_callback_links_nothing(monkeypatch):
    """The attacker starts a link for their account and hands the URL to a victim, who completes it at the provider:
    the victim's identity must not land on the attacker's account."""
    mallory, victim, p = _user("mallory"), _user("victim"), _provider()
    h = Harness(monkeypatch, [mallory, victim], [p])
    status, out = h.start_link(p, verifier="mallory-tab")          # mallory's tab started it
    state, _ = h.state_of(out["authorization_url"])
    h.claims_override = {"sub": "victim-subject", "email": "victim@example.test"}
    status, location, _ = h.callback(p, state)                       # the victim's browser comes back
    assert location.startswith("/#sso-linked=")
    # The victim's tab has no verifier for this code and another session: nothing is linked to anyone.
    h.current_user, h.session_hash = victim, "victim-session"
    assert h.finish_link(location, verifier="victim-tab")[0] == 409
    assert h.identities() == []
    # Mallory, who knows the verifier, cannot claim it from another session either (the code is spent).
    h.current_user, h.session_hash = mallory, "sess-hash"
    assert h.finish_link(location, verifier="mallory-tab")[0] == 409 and h.identities() == []


@pytest.mark.parametrize("came_first, answer", [("a reset", 401), ("a switch-off", 403)])
@pytest.mark.parametrize("step", ["link", "unlink"])
def test_no_way_in_is_added_or_taken_away_after_an_administrators_change(monkeypatch, step, came_first, answer):
    """Made while the request waited for the account's turn. A reset ends the session to shut out whoever was signed
    in, and an identity linked after it would have let them back in. Mutations: the session and the account not read
    again in the turn, at the link or at the unlink: each goes through."""
    alice, p = _user(), _provider(policy={"sso_lapse_ends_sign_in": False})            # an unlink in one step
    held = [] if step == "link" else [_identity(alice, p, last_sign_in_at=datetime.utcnow())]
    h = Harness(monkeypatch, [alice], [p], identities=list(held))
    if step == "link":
        location = h.callback(p, h.state_of(h.start_link(p)[1]["authorization_url"])[0])[1]

    def the_change_had_the_turn(db, owner):
        if came_first == "a switch-off":
            alice.is_active = False
        else:           # no session is kept here: one that is asked for has ended
            monkeypatch.setattr(h.S, "_comes_with_a_token", lambda request: True)
    monkeypatch.setattr(h.S, "_sessions_turn", the_change_had_the_turn)
    status, body = (h.finish_link(location) if step == "link"
                    else _call(h.S, "DELETE", f"/users/me/identities/{held[0].id}")[:2])
    assert status == answer, body
    assert h.identities() == held


def test_a_link_needs_a_session_that_proved_the_password_and_the_factor(monkeypatch):
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p])
    h.session_claims = {"amr": [], "mfa_at": None}
    status, out = h.start_link(p)
    assert status == 403 and out["detail"]["reason"] == "password_proof_required"
    from app.core.models import SecondFactorEnrollment
    h.db.rows_of(SecondFactorEnrollment).append(types.SimpleNamespace(id=uuid.uuid4(), user_id=alice.id, method="totp", status="active"))
    # The account holds a factor its session did not give. Where neither the step-up of the link nor a sign-in...
    from app.core.models import SecondFactorAction
    toggles = h.db.rows_of(SecondFactorAction)

    def asked(**rows):
        del toggles[:]
        toggles.extend(types.SimpleNamespace(key=key, require_otp=otp, require_password=False)
                       for key, otp in rows.items())
    h.session_claims = {"amr": ["pwd"]}
    # ...the step-up does not ask for the factor and a sign-in would: refused, and signing in again gives it.
    asked(**{"account.second_factor": False, "login": True})
    status, out = h.start_link(p)
    assert status == 403 and out["detail"]["reason"] == "second_factor_proof_required"
    assert out["detail"]["message"] == "Sign in with your second factor before adding a sign-in method."
    # The step-up asks for it (as it does unless an administrator turned that off): its receipt is the proof.
    del h.step_ups[:]
    for rows in ({}, {"login": False}, {"account.second_factor": True, "login": False}):
        asked(**rows)
        assert h.start_link(p)[0] == 200, rows
    assert h.step_ups == ["account.second_factor"] * 3
    # No sign-in asks for the factor, nor does the step-up: no session could have given it, and the link goes on.
    asked(**{"account.second_factor": False, "login": False})
    assert h.start_link(p)[0] == 200
    asked(**{"account.second_factor": False, "login": True})
    h.session_claims = {"amr": ["pwd", "totp"], "mfa_at": 1}
    assert h.start_link(p)[0] == 200
    del toggles[:]
    # A session from before tokens named their proofs began with the password, and is carried on by renewals.
    h.session_claims = {"sub": str(alice.id), "exp": 1}
    assert h.start_link(p)[0] == 200
    # No token read at all is no proof, and neither is a list of proofs that is no list.
    for claims in ({}, {"sub": str(alice.id), "amr": "pwd"}, {"sub": str(alice.id), "amr": ["hwk"]}):
        h.session_claims = claims
        status, out = h.start_link(p)
        assert status == 403 and out["detail"]["reason"] == "password_proof_required", claims
    # A passkey taken from the vault's offer is not asked for after the password, so no sign-in could have given it.
    from app.core import webauthn_settings
    from app.core.models import WebAuthnCredential
    monkeypatch.setattr(webauthn_settings, "address_now", lambda: "vault.example.test")
    key = types.SimpleNamespace(id=uuid.uuid4(), user_id=alice.id, rp_id="vault.example.test", uv_initialized=True, cose_alg=-7,
                                retired_at=None, provisional_until=None, created_at=datetime.utcnow(),
                                asked_after_password=False)
    del h.db.rows_of(SecondFactorEnrollment)[:]
    h.db.rows_of(WebAuthnCredential).append(key)
    asked(**{"account.second_factor": False, "login": True})
    h.session_claims = {"amr": ["pwd"]}
    assert h.start_link(p)[0] == 200
    key.asked_after_password = None
    assert h.start_link(p)[1]["detail"]["reason"] == "second_factor_proof_required"
    del toggles[:]
    h.session_claims = {"amr": ["pwd", "totp"], "mfa_at": 1}
    assert _call(h.S, "POST", f"/users/me/identities/{p.id}/start", {})[0] == 422          # the tab verifier is required
    alice._is_temp_session = True
    assert h.start_link(p)[0] == 403 and _call(h.S, "GET", "/users/me/identities")[0] == 403


def test_a_link_met_by_a_change_of_the_account_is_answered_as_busy_and_links_nothing(monkeypatch):
    """The account's turn was held for longer than a link waits: said as busy, by a reason of its own, not as a
    refusal of the identity and not as a provider that could not be reached. The one-time code is spent by then,
    so the answer names no time to send it again after: the sentence says to start the link again."""
    from app.services import oidc_client as oc
    from app.services import sso_sign_in as sso
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p])
    status, out = h.start_link(p)
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state)
    assert location.startswith("/#sso-linked=")

    def busy(db, user):
        raise sso.Refusal(sso.BUSY, sso.ACCOUNT_BUSY)
    monkeypatch.setattr(sso, "decide_in_the_accounts_turn", busy)
    code = parse_qs(location.split("#", 1)[1])["sso-linked"][0]
    status, body, headers = _call(h.S, "POST", "/users/me/identities/finish", {"code": code, "verifier": "link-tab"})
    assert status == 503 and "retry-after" not in headers, (body, headers)
    assert body["detail"] == {"reason": "busy",
                              "message": "Your account is being changed right now. Start the link again in a moment."}
    assert len(h.identities()) == 0
    assert any(a[0] == "sso_flow_refused" and a[2].get("reason") == "busy" and a[2].get("purpose") == "link"
               for a in h.audits), h.audits
    # The same code spent: the request sent again finds nothing to finish.
    assert _call(h.S, "POST", "/users/me/identities/finish", {"code": code, "verifier": "link-tab"})[0] != 200
    assert oc.TEMPORARILY_UNAVAILABLE != sso.BUSY


def test_an_identity_already_on_another_account_is_not_linked_twice(monkeypatch):
    alice, bob, p = _user(), _user("bob"), _provider()
    h = Harness(monkeypatch, [alice, bob], [p], identities=[_identity(bob, p)])
    status, out = h.start_link(p)
    state, _ = h.state_of(out["authorization_url"])
    assert h.callback(p, state)[1] == "/#sso-error=already_linked"
    assert len(h.identities()) == 1
    # The service's own rule: one identity per provider per account, whoever asks.
    from app.services import sso_sign_in as sso
    answer = sso.ProviderAnswer(claims={}, subject="subject-2", issuer=ISSUER, tenant_id=None, email=None,
                                email_verified=False, display_name=None, auth_time=None)
    with pytest.raises(sso.Refusal) as e:
        sso.link_identity(h.db, p, bob, answer, linked_by="self")
    assert e.value.code == "not_this_account"
    # A deactivated account cannot claim a link it started.
    status, out = h.start_link(p)
    state, _ = h.state_of(out["authorization_url"])
    h.claims_override = {"sub": "subject-3"}
    status, location, _ = h.callback(p, state)
    assert location.startswith("/#sso-linked=")
    alice.is_active = False
    assert h.finish_link(location)[0] == 409 and len(h.identities()) == 1


def test_an_unlink_is_the_owners_and_keeps_the_last_way_in_of_an_sso_only_account(monkeypatch):
    alice, bob, p = _user(sso_only=True), _user("bob"), _provider(policy=ONE_STEP)
    identity, bobs = _identity(alice, p), _identity(bob, p, subject="bob-subject")
    h = Harness(monkeypatch, [alice, bob], [p], identities=[identity, bobs])
    status, out, _ = _call(h.S, "DELETE", f"/users/me/identities/{identity.id}")
    assert status == 409 and "no other identity on a provider that is on can sign you in now" in out["detail"]
    alice.sso_only = False
    assert _call(h.S, "DELETE", f"/users/me/identities/{uuid.uuid4()}")[0] == 404
    assert _call(h.S, "DELETE", f"/users/me/identities/{bobs.id}")[0] == 404           # someone else's
    assert len(h.identities()) == 2
    # What came through the identity ends with it: the sessions made by a sign-in through it (and no other: not
    # one through another identity of the provider, not one of another provider), and the account's sign-ins under
    # way (and nobody else's).
    from app.core.models import ActiveSession, PendingLogin, SsoSession
    q = _provider(name="Fabrikam", policy=ONE_STEP)
    through, bobs_own, elsewhere = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    h.db.rows_of(ActiveSession).extend([types.SimpleNamespace(id=through, user_id=alice.id),
                                         types.SimpleNamespace(id=bobs_own, user_id=bob.id),
                                         types.SimpleNamespace(id=elsewhere, user_id=alice.id)])
    h.db.rows_of(SsoSession).extend([
        types.SimpleNamespace(session_id=through, provider_id=p.id, idp_sub="subject-1"),
        types.SimpleNamespace(session_id=bobs_own, provider_id=p.id, idp_sub="bob-subject"),
        types.SimpleNamespace(session_id=elsewhere, provider_id=q.id, idp_sub="subject-1")])
    mine = types.SimpleNamespace(id=uuid.uuid4(), user_id=alice.id, consumed_at=None)
    others = types.SimpleNamespace(id=uuid.uuid4(), user_id=bob.id, consumed_at=None)
    h.db.rows_of(PendingLogin).extend([mine, others])
    revoked, turns = [], []
    monkeypatch.setattr(h.S, "_revoke_sessions", lambda db, **kw: revoked.append(kw) or len(kw["session_ids"]))
    monkeypatch.setattr(h.S, "_sessions_turn", lambda db, owner: turns.append(owner))
    status, out, _ = _call(h.S, "DELETE", f"/users/me/identities/{identity.id}")
    assert status == 200 and out == {"removed": True, "sessions_ended": 1, "ended_this_session": False}, out
    assert h.identities() == [bobs]
    assert revoked == [{"session_ids": [through], "actor_username": "alice", "durable": True}]
    # The account's turn: before its identities are read, where its flag is settled, and where what came through
    # this identity ends. Taken again, a turn the transaction holds waits for nothing.
    assert turns and {str(owner) for owner in turns} == {str(alice.id)} and str(turns[0]) == str(alice.id)
    assert mine.consumed_at is not None and others.consumed_at is None
    unlinked = [a for a in h.audits if a[0] == "sso_identity_unlinked"]
    assert len(unlinked) == 1 and unlinked[0][2]["sessions"] == 1 and h.step_ups.count("account.second_factor") == 4
    assert h.notices[-1][1] == "A sign-in method was removed from your account"


# --------------------------------------------------------------------------- a test sign-in

def test_a_test_sign_in_is_claimed_by_the_administrators_tab_and_changes_nothing_else(monkeypatch):
    root, p = _user("root", role="admin"), _provider(state="tested")
    h = Harness(monkeypatch, [root], [p])
    from app.core import sso_state
    from app.services import sso_sign_in as sso
    url = sso.start(p, purpose=sso_state.TEST, source="s", client_ip="203.0.113.9", verifier_hash=_h("test-tab"),
                    user_id=root.id, session_hash="sess-hash")
    state, _ = h.state_of(url)
    h.claims_override = {"groups": ["staff", "admins"], "amr": ["pwd", "mfa"], "acr": "2", "email_verified": "true"}
    status, location, _ = h.callback(p, state)
    assert location.startswith("/#sso-test="), location
    assert p.last_test is None                                    # nothing written at the callback
    assert h.finish_test(p, location, verifier="other")[0] == 409 and p.last_test is None
    # Claimed from the right tab (a fresh test: the first claim spent the code).
    url = sso.start(p, purpose=sso_state.TEST, source="s", client_ip="203.0.113.9", verifier_hash=_h("test-tab"),
                    user_id=root.id, session_hash="sess-hash")
    state, _ = h.state_of(url)
    status, location, _ = h.callback(p, state)
    status, body = h.finish_test(p, location)
    assert status == 200, body
    summary = p.last_test
    assert summary["outcome"] == "ok" and summary["tester"] == "root" and summary["auth_time_present"] is True
    assert summary["amr"] == ["pwd", "mfa"] and summary["acr"] == "2" and summary["groups"] == ["admins", "staff"]
    assert summary["email_verified"] is False                   # a string "true" is not verified
    assert "sub" in summary["claim_names"] and "would" in summary
    assert "subject-1" not in json.dumps(summary) and "alice@example.test" not in json.dumps(summary)
    assert h.identities() == [] and not [k for k in h.redis.rows if k.startswith("signin:code:")]
    assert any(a[0] == "sso_provider_tested" for a in h.audits) and all(a[0] != "login_success" for a in h.audits)
    # A test's code cannot be claimed as a link, and vice versa.
    url = sso.start(p, purpose=sso_state.TEST, source="s", client_ip="203.0.113.9", verifier_hash=_h("test-tab"),
                    user_id=root.id, session_hash="sess-hash")
    state, _ = h.state_of(url)
    status, location, _ = h.callback(p, state)
    code = parse_qs(location.split("#", 1)[1])["sso-test"][0]
    assert _call(h.S, "POST", "/users/me/identities/finish", {"code": code, "verifier": "test-tab"})[0] == 409


def test_a_link_or_test_state_without_its_tab_and_session_cannot_be_claimed(monkeypatch):
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p])
    from app.core import sso_state
    from app.services import sso_sign_in as sso
    # A link state made with no tab verifier (nothing could ever claim it): the callback refuses before the handover.
    url = sso.start(p, purpose=sso_state.LINK, source="s", client_ip="203.0.113.9", user_id=alice.id, session_hash="sess-hash")
    state, record = h.state_of(url)
    assert record["verifier_hash"] is None
    status, location, _ = h.callback(p, state)
    assert location == "/#sso-error=purpose_not_ready" and not [k for k in h.redis.rows if k.startswith("sso:handover:")]
    # The same without the session that started it.
    url = sso.start(p, purpose=sso_state.LINK, source="s", client_ip="203.0.113.9", verifier_hash=_h("t"), user_id=alice.id)
    state, _ = h.state_of(url)
    assert h.callback(p, state)[1] == "/#sso-error=purpose_not_ready" and h.identities() == []


def test_a_providers_time_claim_is_bounded_before_the_platform_sees_it():
    set_bare_api_env()
    from datetime import datetime as _dt, timezone as _tz
    from app.services import sso_sign_in as sso
    assert sso._as_time(1_800_000_000) == _dt.fromtimestamp(1_800_000_000, tz=_tz.utc)
    assert sso._as_time(2 ** 33 - 1) is not None
    for bad in (-5, -1, 2 ** 33, 2 ** 40, 10 ** 11, True, False, "yesterday", None, float("nan"), float("inf")):
        assert sso._as_time(bad) is None, bad


# --------------------------------------------------------------------------- the provider's part, off the event loop

async def _request(S, method, url, body=None):
    """One request through the app on the running loop: (status, body, the loop time it finished)."""
    import asyncio
    out, chunks = {}, []
    path, _, query = url.partition("?")
    scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
             "query_string": query.encode(), "headers": [(b"content-type", b"application/json")],
             "client": ("203.0.113.9", 1234), "server": ("testserver", 80), "scheme": "https"}
    payload = json.dumps(body).encode() if body is not None else b""

    async def receive():
        return {"type": "http.request", "body": payload, "more_body": False}

    async def send(msg):
        if msg["type"] == "http.response.start":
            out["status"] = msg["status"]
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))
    await S.app(scope, receive, send)
    return out["status"], b"".join(chunks), asyncio.get_running_loop().time()


def _slow_fetch(h, monkeypatch, *, slow: str, seconds: float, release=None):
    """The harness's provider, with the endpoint ``slow`` (a URL suffix) answering after ``seconds`` (or when
    ``release`` is set); every fetch records the thread it ran on."""
    import threading
    from app.services import oidc_client as oc
    inner = h.provider_fetch
    h.fetch_threads = []

    def fetch(url, **kw):
        h.fetch_threads.append((url.rsplit("/", 1)[-1], threading.current_thread().name))
        if url.endswith(slow):
            (release or threading.Event()).wait(seconds)
        return inner(url, **kw)
    monkeypatch.setattr(oc, "fetch_json", fetch)


def test_the_provider_is_called_off_the_event_loop_in_its_own_pool(monkeypatch):
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    _slow_fetch(h, monkeypatch, slow="nothing", seconds=0)
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state)
    assert status == 302 and location.startswith("/#sso="), location
    names = [name for name, _ in h.fetch_threads]
    assert "openid-configuration" in names and "token" in names and "certs" in names, names
    # Every fetch ran in the provider pool: none on the loop's thread, none in the pool password sign-ins use.
    assert all(thread.startswith("sso-provider") for _, thread in h.fetch_threads), h.fetch_threads


def test_the_loop_answers_other_requests_while_a_provider_is_slow(monkeypatch):
    import asyncio
    import threading
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p])
    # The provider answers once the other request has been answered (at the latest after 15 s, within the provider
    # wait): a loop held by the provider's call could not answer the other request until the call ended.
    release = threading.Event()
    _slow_fetch(h, monkeypatch, slow="openid-configuration", seconds=15, release=release)

    async def both():
        loop = asyncio.get_running_loop()
        slow = asyncio.ensure_future(_request(h.S, "POST", f"/auth/sso/{p.id}/start", {"verifier_hash": _h("tab")}))
        deadline = loop.time() + 30
        while not any(name == "openid-configuration" for name, _ in h.fetch_threads) and loop.time() < deadline:
            await asyncio.sleep(0.01)                   # until the provider is asked
        quick = await _request(h.S, "GET", "/auth/sso/reasons")
        released = loop.time()
        release.set()
        slow = await slow
        return released, quick, slow
    try:
        released, quick, slow = run_coroutine(both(), timeout=60)
    finally:
        release.set()
    assert quick[0] == 200 and slow[0] == 200, (quick[:2], slow[:2])
    # The other request was answered while the provider was still thinking, not after it.
    assert quick[2] <= released <= slow[2], (quick[2], released, slow[2])


def test_a_provider_that_does_not_answer_in_time_is_temporarily_unavailable(monkeypatch):
    import threading
    from app.api import sso_router
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    monkeypatch.setattr(sso_router, "PROVIDER_WAIT_SECONDS", 0.3)
    # The waits the router gives the provider's calls, read as it gives them: the clock below only catches a call
    # held some other way, with seconds to spare on a host as loaded as a full test run.
    import types
    waits = []
    real_wait_for = sso_router.asyncio.wait_for

    def wait_for(awaitable, timeout):
        waits.append(timeout)
        return real_wait_for(awaitable, timeout)

    monkeypatch.setattr(sso_router, "asyncio", types.SimpleNamespace(**{**vars(sso_router.asyncio),
                                                                         "wait_for": wait_for}))
    releases = []
    try:
        # The start: discovery hangs (until the test lets it go, a minute at most). A 503 with the reason, within
        # the wait of 0.3 s, and no state made.
        releases.append(threading.Event())
        _slow_fetch(h, monkeypatch, slow="openid-configuration", seconds=60, release=releases[-1])
        began = time.monotonic()
        status, out = h.start(p)
        assert status == 503 and out["detail"]["reason"] == "temporarily_unavailable", out
        assert len(waits) == 1 and 0 < waits[0] <= 0.3, waits
        assert time.monotonic() - began < 20
        assert not any(k.startswith("sso:state:") for k in h.redis.rows)
        # The callback: discovery answers, the token endpoint hangs. A reason in the fragment and a refusal row.
        releases[-1].set()
        _slow_fetch(h, monkeypatch, slow="nothing", seconds=0)
        status, out = h.start(p)
        assert status == 200, out
        state, _ = h.state_of(out["authorization_url"])
        releases.append(threading.Event())
        _slow_fetch(h, monkeypatch, slow="/token", seconds=60, release=releases[-1])
        waits.clear()
        began = time.monotonic()
        status, location, _ = h.callback(p, state)
        assert status == 302 and location == "/#sso-error=temporarily_unavailable", location
        assert waits and all(0 < wait <= 0.3 for wait in waits), waits
        assert time.monotonic() - began < 20
        assert ("sso_sign_in_refused", "failure",
                {"provider_id": str(p.id), "purpose": "sign_in", "reason": "temporarily_unavailable"}) in h.audits
    finally:
        for release in releases:
            release.set()


def test_calls_that_outlive_their_request_never_queue_the_next_ones(monkeypatch):
    import threading
    from app.api import sso_router
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p])
    _slow_fetch(h, monkeypatch, slow="nothing", seconds=0)

    class _Places(threading.BoundedSemaphore):
        """Records how each take of a place may wait for one."""

        def __init__(self, value):
            super().__init__(value)
            self.asked = []

        def acquire(self, blocking=True, timeout=None):
            self.asked.append((blocking, timeout))
            return super().acquire(blocking, timeout)

    full = _Places(1)
    assert full.acquire(blocking=False)
    full.asked.clear()
    monkeypatch.setattr(sso_router, "_provider_threads", full)
    began = time.monotonic()
    status, out = h.start(p)
    assert status == 503 and out["detail"]["reason"] == "temporarily_unavailable", out
    # At once: the start asked for a place without waiting for one (one that waited would wait out the provider
    # wait). The clock only catches a start held some other way, with seconds to spare on a loaded host.
    assert full.asked == [(False, None)], full.asked
    assert time.monotonic() - began < 10 and h.fetch_threads == []
    # A place freed is a place used, and the call gives it back when it ends.
    full.release()
    status, out = h.start(p)
    assert status == 200, out
    assert full.acquire(blocking=False)
    assert sso_router.PROVIDER_THREADS >= 4 and 5 <= sso_router.PROVIDER_WAIT_SECONDS <= 30


def test_the_routes_that_reach_the_provider_hold_no_sign_in_slot_and_let_go_of_the_database(monkeypatch):
    """A slow provider must not hold what password sign-in waits on: these routes take none of the server's sign-in
    slots, and each ends its read transaction before it waits on the provider, handing the worker a plain view of
    the provider row. A full provider pool at the callback answers with the state unspent."""
    import threading
    from app.api import sso_router
    from app.core import auth_offload as ao
    from app.services import sso_sign_in as sso
    from fastapi.routing import APIRoute
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    inner, events = h.provider_fetch, []

    def fetch(url, **kw):
        events.append("fetch " + url.rsplit("/", 1)[-1])
        return inner(url, **kw)
    monkeypatch.setattr(sso.oc, "fetch_json", fetch)
    release = sso_router._release_database

    def released(db):
        events.append("released")
        release(db)
    monkeypatch.setattr(sso_router, "_release_database", released)
    # What it does: end the read transaction (here, the store's rollback).
    probe = DB({})
    release(probe)
    assert probe.log[-1] == ("rollback",)
    given = []
    real_start = sso.start
    monkeypatch.setattr(sso, "start", lambda row, **kw: given.append(row) or real_start(row, **kw))
    status, out = h.start(p)
    assert status == 200, out
    state, _ = h.state_of(out["authorization_url"])
    # The worker was handed a plain view of the row, not the session's row, and the request had let go first.
    assert given and given[0] is not p and given[0].id == p.id and given[0].issuer == p.issuer
    assert events[:2] == ["released", "fetch openid-configuration"], events
    # A full pool at the callback: a redirect into the app, the state not spent; with a place free it finishes.
    full = threading.BoundedSemaphore(1)
    assert full.acquire(blocking=False)
    monkeypatch.setattr(sso_router, "_provider_threads", full)
    status, location, _ = h.callback(p, state)
    assert status == 302 and location == "/#sso-error=temporarily_unavailable", location
    assert "sso:state:" + state in h.redis.rows
    full.release()
    events.clear()
    status, location, _ = h.callback(p, state)
    assert status == 302 and location.startswith("/#sso="), location
    assert events[:2] == ["released", "fetch token"], events
    assert h.finish(location)[0] == 200
    # None of the four routes takes a sign-in slot.
    wanted = {"start_sign_in", "sign_in_callback", "start_reauth", "start_link"}
    found = set()
    for route in sso_router.router.routes:
        if isinstance(route, APIRoute) and route.endpoint.__name__ in wanted:
            calls = {d.call for d in route.dependant.dependencies}
            assert ao.auth_offload_slot not in calls, route.path
            found.add(route.endpoint.__name__)
    assert found == wanted


def test_a_call_keeps_its_place_until_its_work_ends_and_a_call_never_run_gives_it_back(monkeypatch):
    import asyncio
    import threading
    import time as _time
    from concurrent.futures import ThreadPoolExecutor
    from app.api import sso_router
    from app.services import oidc_client as oc
    places = threading.BoundedSemaphore(2)
    monkeypatch.setattr(sso_router, "_provider_threads", places)
    release = threading.Event()
    hung = threading.Event()

    def stuck():
        hung.set()
        release.wait(10)
        return "late"

    async def timed_out():
        loop = asyncio.get_running_loop()
        try:
            await sso_router._provider_call(stuck, deadline=loop.time() + 0.2)
        except oc.OidcError as exc:
            return exc.code
    try:
        assert run_coroutine(timed_out(), timeout=10) == "temporarily_unavailable"
        assert hung.is_set()
        # The request stopped waiting; its call still runs and still holds its place.
        assert places._value == 1
    finally:
        release.set()
    for _ in range(100):
        if places._value == 2:
            break
        _time.sleep(0.02)
    assert places._value == 2
    # No time left: nothing is submitted and no place is taken.
    ran = []

    async def too_late():
        loop = asyncio.get_running_loop()
        try:
            await sso_router._provider_call(lambda: ran.append(1), deadline=loop.time() - 0.001)
        except oc.OidcError as exc:
            return exc.code
    assert run_coroutine(too_late(), timeout=10) == "temporarily_unavailable"
    assert ran == [] and places._value == 2
    # A call cancelled while it waits for a thread (the pool busy) gives its place back without ever running.
    pool = ThreadPoolExecutor(max_workers=1)
    monkeypatch.setattr(sso_router, "_provider_pool", pool)
    blocker = threading.Event()
    pool.submit(blocker.wait, 10)

    async def cancelled():
        loop = asyncio.get_running_loop()
        task = asyncio.ensure_future(sso_router._provider_call(lambda: ran.append(2), deadline=loop.time() + 5))
        await asyncio.sleep(0.05)
        assert places._value == 1
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        return places._value
    try:
        assert run_coroutine(cancelled(), timeout=10) == 2
    finally:
        blocker.set()
        pool.shutdown(wait=True)
    assert ran == []


def test_no_route_calls_the_provider_on_the_event_loop():
    """Structural: inside every async route of the single sign-on router, a call that reaches the provider is made in
    a function handed off the loop (a lambda or a nested function), never directly; the sign-out, which may read the
    provider's discovery, is a plain function, which the framework runs in its thread pool."""
    import ast
    import inspect
    from app.api import sso_router
    reaching = {("sso", "start"), ("sso", "verified_answer"), ("sso", "provider_logout_url"), ("oc", "discover"),
                ("oc", "exchange_code"), ("oc", "verify_id_token"), ("oc", "verify_logout_token"),
                ("oc", "signing_keys"), ("oc", "userinfo"), ("oc", "fetch_json")}
    tree = ast.parse(inspect.getsource(sso_router))
    direct = []

    def walk(node, deferred):
        for child in ast.iter_child_nodes(node):
            func = child.func if isinstance(child, ast.Call) else None
            if not deferred and isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) \
                    and (func.value.id, func.attr) in reaching:
                direct.append((func.value.id + "." + func.attr, child.lineno))
            walk(child, deferred or isinstance(child, (ast.Lambda, ast.FunctionDef)))
    routes = [n for n in tree.body if isinstance(n, ast.AsyncFunctionDef)]
    assert len(routes) >= 8
    for route in routes:
        walk(route, False)
    assert direct == [], direct
    assert not inspect.iscoroutinefunction(_api().sign_out)


def test_a_sign_in_goes_through_while_the_provider_cannot_serve_its_discovery_or_keys(monkeypatch, caplog):
    import logging
    from app.services import oidc_client as oc
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state)
    assert h.finish(location)[0] == 200
    # The hour's copies lapse, and the provider's discovery and keys fail; its token endpoint still answers.
    for key in [k for k in oc._DEFAULT_CACHE._rows if k.startswith(("sso:disc:", "sso:jwks:"))]:
        oc._DEFAULT_CACHE.clear(key)
    inner = h.provider_fetch

    def broken(url, **kw):
        if url.endswith(("openid-configuration", "/certs")):
            raise oc.OidcError(oc.PROVIDER_ERROR, "the provider answered 500")
        return inner(url, **kw)
    monkeypatch.setattr(oc, "fetch_json", broken)
    caplog.set_level(logging.WARNING, logger="dockvault.sso")
    status, out = h.start(p)
    assert status == 200, out
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state)
    assert status == 302 and location.startswith("/#sso="), location
    assert h.finish(location)[0] == 200
    warned = [r.getMessage() for r in caplog.records if "could not be fetched" in r.getMessage()]
    assert any("discovery document" in w for w in warned) and any("key set" in w for w in warned), warned


# --------------------------------------------------------------------------- a refusal at the provider ends access

def _refusal_world(monkeypatch, **policy):
    alice, root = _user(), _user("root", role="admin")
    p = _provider(policy={"sso_required_groups": ["vault-users"], **policy})
    identity = _identity(alice, p, refused_at=None)
    h = Harness(monkeypatch, [alice, root], [p], identities=[identity])
    h.revoked = []
    monkeypatch.setattr(h.S, "_revoke_sessions", lambda db, **kw: h.revoked.append(kw) or 2)
    monkeypatch.setattr(h.S, "_active_admins", lambda db: [root])

    def callback_with(**claims):
        h.claims_override = claims
        status, out = h.start(p)
        state, _ = h.state_of(out["authorization_url"])
        return h.callback(p, state)[1]
    return h, alice, root, p, identity, callback_with


def test_a_verified_refusal_of_a_known_identity_ends_its_access_until_the_provider_admits_it(monkeypatch):
    from app.services import sso_freshness as F
    h, alice, root, p, identity, callback_with = _refusal_world(monkeypatch)
    p.label = "Contoso"                                  # what its button says, and how alice knows it
    from app.core.models import PendingLogin
    pending = types.SimpleNamespace(id=uuid.uuid4(), user_id=alice.id, consumed_at=None)
    others = types.SimpleNamespace(id=uuid.uuid4(), user_id=root.id, consumed_at=None)
    h.db.rows_of(PendingLogin).extend([pending, others])
    # A missing claim refuses the sign-in and ends nothing: it is not proof.
    assert callback_with(groups=...) == "/#sso-error=restriction_claim_missing"
    assert identity.refused_at is None and h.revoked == []
    # A verified token whose groups leave the person out ends their access.
    assert callback_with(groups=["sales"]) == "/#sso-error=restricted"
    assert identity.refused_at is not None
    assert h.revoked == [{"user_id": alice.id, "actor_username": "system", "durable": True}]
    assert ("sso_access_ended_by_refusal", "success",
            {"provider_id": str(p.id), "identity_id": str(identity.id), "sessions": 2}) in h.audits
    assert ("sso_sign_in_refused", "failure",
            {"provider_id": str(p.id), "purpose": "sign_in", "reason": "restricted"}) in h.audits
    assert ([str(root.id)], "contoso refused alice: sessions ended, keys paused") in h.notices
    # Alice is told too, once, of what ended and what is paused, and that her password does not sign her in
    # either (the provider closes the other ways in). She holds no passkey, and none is named.
    to_alice = [(title, body) for ids, title, body in h.notice_bodies if ids == [str(alice.id)]]
    assert to_alice == [("Contoso no longer admits your account here", (
        "Contoso left your account out at your last sign-in there (a tenant, a domain or a required group). Your "
        "sessions here ended, and your SSH keys, temporary credentials and devices are paused until Contoso admits "
        "you again or an administrator lifts the refusal. Your password does not sign you in either until then."))]
    # A sign-in already under way for alice ends with the refusal; another account's does not.
    assert pending.consumed_at is not None and others.consumed_at is None
    assert F.lapsed(h.db, alice.id) is not None
    # A sign-in the provider admits answers the refusal (a moment later: a handover keeps whole seconds, and one made
    # in the same second as a refusal counts as overtaken by it).
    from datetime import timedelta
    identity.refused_at -= timedelta(seconds=2)
    location = callback_with(groups=["vault-users"])
    assert location.startswith("/#sso="), location
    assert h.finish(location)[0] == 200
    assert F.lapsed(h.db, alice.id) is None


def test_the_callbacks_error_is_logged_as_a_code_of_the_protocol_or_not_at_all(monkeypatch, caplog):
    """Anyone can call the callback with an ``error`` of their choosing: it has no session, and the state comes
    from the start route. Only a value shaped like an error code of the protocol is written to the log; any other
    text is named, never copied, so a caller cannot write a line of their own into it."""
    import logging
    from app.api import sso_router
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p], identities=[_identity(alice, p)])

    def refused_with(error):
        status, out = h.start(p)
        state, _ = h.state_of(out["authorization_url"])
        caplog.clear()
        with caplog.at_level(logging.INFO, logger="dockvault.sso"):
            assert h.callback(p, state, code=None, error=error)[1] == "/#sso-error=provider_error"
        return [r.getMessage() for r in caplog.records if "sso callback error" in r.getMessage()]

    assert refused_with("access_denied") == [f"sso callback error for provider {p.id}: access_denied"]
    for chosen in ("x%0d%0a2026-11-13 forged line", "Access_Denied", "a" * 41, "access denied", "<b>", "0"):
        assert refused_with(chosen) == [f"sso callback error for provider {p.id}: unrecognised"], chosen
    assert sso_router._logged_error(None) == "no code" and sso_router._logged_error("login_required") == "login_required"
    assert sso_router._logged_error("a" * 40) == "a" * 40 and sso_router._logged_error(["access_denied"]) == "unrecognised"
    assert sso_router._logged_error("access_denied\n") == "unrecognised"


def test_a_refusal_ends_nothing_when_the_option_is_off_or_the_subject_is_nobodys(monkeypatch):
    h, alice, root, p, identity, callback_with = _refusal_world(monkeypatch, sso_refusal_ends_access=False)
    assert callback_with(groups=["sales"]) == "/#sso-error=restricted"
    assert identity.refused_at is None and h.revoked == []
    assert not any(a == "sso_access_ended_by_refusal" for a, _, _ in h.audits)
    assert not any(ids == [str(alice.id)] for ids, _title in h.notices)         # nothing ended: nothing to tell
    p.policy = {"sso_required_groups": ["vault-users"]}
    assert callback_with(groups=["sales"], sub="somebody-else") == "/#sso-error=restricted"
    assert identity.refused_at is None and h.revoked == []


def test_the_administrators_user_list_shows_when_keys_pause(monkeypatch):
    from datetime import timedelta
    listed = dict(password_set_by=None, password_set_by_other_at=None)
    root, alice, bob = _user("root", role="admin", **listed), _user(**listed), _user("bob", **listed)
    p = _provider(policy={"sso_freshness_days": 30})
    signed_in = datetime.utcnow() - timedelta(days=10)
    h = Harness(monkeypatch, [root, alice, bob], [p], identities=[_identity(alice, p, last_sign_in_at=signed_in)])
    import app.core.endpoint_permissions as ep
    monkeypatch.setattr(ep, "check_endpoint_permission", lambda *a, **k: None)
    rows = [r.model_dump() for r in run_coroutine(h.S.list_users(current_user=root, db=h.db))]
    by_name = {r["username"]: r for r in rows}
    assert by_name["alice"]["sso_freshness"] == {"due": (signed_in + timedelta(days=30)).isoformat() + "Z",
                                                 "provider": "contoso", "lapsed": False, "refused": False,
                                                 "provider_on": True, "held": False}
    assert by_name["bob"]["sso_freshness"] is None and by_name["root"]["sso_freshness"] is None


def test_an_administrator_clears_a_refusal_under_the_step_up_and_never_their_own(monkeypatch):
    from app.api import sso_admin_router as A
    from app.services import sso_freshness as F
    root, alice = _user("root", role="admin"), _user()
    p = _provider(state="disabled")
    identity = _identity(alice, p, refused_at=datetime.utcnow())
    own = _identity(root, p, subject="subject-root", refused_at=datetime.utcnow())
    h = Harness(monkeypatch, [root, alice], [p], identities=[identity, own])
    # The route is an administrator's, under the sign-in policy step-up.
    assert A._step_up.action == "admin.auth_policy.write"
    steps = []
    monkeypatch.setattr(A, "_step_up", lambda db, user, request: steps.append(user.username))
    from app.api import sso_providers_router as R
    told = []
    monkeypatch.setattr(R, "_tell_administrators", lambda by, title, body: told.append((by, title, body)))
    # The provider is disabled, and the refusal it recorded still pauses alice's keys.
    assert F.lapsed(h.db, alice.id) is not None
    status, body, _ = _call(h.S, "POST", f"/admin/sso/identities/{own.id}/clear-refusal")
    assert status == 409 and body["detail"]["reason"] == "own_identity" and steps == [] and own.refused_at is not None
    status, body, _ = _call(h.S, "POST", f"/admin/sso/identities/{identity.id}/clear-refusal")
    assert status == 200 and body == {"cleared": True} and steps == ["root"]
    assert identity.refused_at is None and F.lapsed(h.db, alice.id) is None
    # Lifting it hands a person their keys back: the other administrators are told, once, and only when it was lifted.
    assert len(told) == 1 and told[0][:2] == ("root", "A single sign-on refusal or hold was lifted")
    assert "alice" in told[0][2] and "work again" in told[0][2]
    assert told[0][2].endswith("its SSH keys, temporary credentials and devices work again. Its password signs it in "
                               "again.")
    assert ("sso_refusal_cleared", "success", {"user_id": str(alice.id), "provider_id": str(p.id),
                                               "identity_id": str(identity.id), "target_username": "alice"}) in h.audits
    status, body, _ = _call(h.S, "POST", f"/admin/sso/identities/{identity.id}/clear-refusal")
    assert status == 409 and body["detail"]["reason"] == "not_refused" and steps == ["root"]
    # A refusal the person answered since (the provider admitted a later sign-in) holds nobody: there is nothing to
    # lift, no step-up is asked, nobody is told, and the stamp is left as the record it is.
    stamp = datetime.utcnow() - timedelta(days=3)
    identity.refused_at, identity.last_sign_in_at = stamp, stamp + timedelta(days=1)
    assert F.refusal_in_force(identity) is False and F.lapsed(h.db, alice.id) is None
    status, body, _ = _call(h.S, "POST", f"/admin/sso/identities/{identity.id}/clear-refusal")
    assert status == 409 and body["detail"]["reason"] == "not_refused" and steps == ["root"]
    assert identity.refused_at == stamp
    # Answered while the administrator confirmed who they are: nothing is lifted either.
    identity.last_sign_in_at = stamp - timedelta(days=1)
    assert F.refusal_in_force(identity) is True
    monkeypatch.setattr(A, "_step_up", lambda db, user, request: setattr(identity, "last_sign_in_at", datetime.utcnow()))
    status, body, _ = _call(h.S, "POST", f"/admin/sso/identities/{identity.id}/clear-refusal")
    assert status == 409 and body["detail"]["reason"] == "changed" and identity.refused_at == stamp
    assert _call(h.S, "POST", f"/admin/sso/identities/{uuid.uuid4()}/clear-refusal")[0] == 404
    assert _call(h.S, "POST", "/admin/sso/identities/not-an-id/clear-refusal")[0] == 404
    assert len(told) == 1


@pytest.mark.parametrize("kind", ["its password is one nobody knows", "it has no password at all"])
def test_an_account_with_no_password_it_can_type_does_not_unlink_its_only_way_in(monkeypatch, kind):
    """A passkey of an account whose password nobody knows signs in after its provider only. Unlinked from its only
    provider that is on, such an account had nothing left that signs it in. The unlink is refused as it is for an
    account that signs in only through single sign-on, and says what to do first; with another provider that is
    on, or once the account has a password of its own, it goes through."""
    from app.core import password_origin
    dana, p, q = (_user("dana", sso_only=False), _provider(policy=ONE_STEP),
                  _provider(name="Fabrikam", policy=ONE_STEP))
    dana.password_nobody_knows = None
    if kind == "it has no password at all":
        dana.password_hash = None
    else:
        dana.password_hash = "argon2:of-random-bytes"
        password_origin.mark_nobody_knows(dana)
    identity = _identity(dana, p)
    h = Harness(monkeypatch, [dana], [p, q], identities=[identity])
    path = f"/users/me/identities/{identity.id}"
    status, out, _ = _call(h.S, "DELETE", path)
    assert status == 409 and "no password of its own" in out["detail"] and "Set a password first" in out["detail"], out
    assert h.identities() == [identity]
    # Linked to another provider, but one that is off: still no way in.
    other = _identity(dana, q, subject="at-fabrikam")
    h.identities().append(other)
    q.state = "disabled"
    assert _call(h.S, "DELETE", path)[0] == 409
    q.state = "enabled"
    # On, but it has refused the person since their last sign-in there: nobody gets in through it now.
    other.refused_at, other.last_sign_in_at = datetime.utcnow(), None
    assert _call(h.S, "DELETE", path)[0] == 409
    other.refused_at = None
    monkeypatch.setattr(h.S, "_revoke_sessions", lambda db, **kw: 0)
    # Another unlink, of the other identity, got the account's turn first: this one waits for it and then finds
    # the identity it counted on gone.
    turns = []

    def the_other_unlink_went_first(db, owner):
        turns.append(str(owner))
        if other in h.identities():
            h.identities().remove(other)
    monkeypatch.setattr(h.S, "_sessions_turn", the_other_unlink_went_first)
    assert _call(h.S, "DELETE", path)[0] == 409 and turns == [str(dana.id)] and h.identities() == [identity]
    h.identities().append(other)
    monkeypatch.setattr(h.S, "_sessions_turn", lambda db, owner: None)
    status, out, _ = _call(h.S, "DELETE", path)
    assert status == 200 and out["removed"] is True and h.identities() == [other], out
    # A password of its own (the mark no longer fits): the last identity goes like anybody's.
    dana.password_hash = "x"
    status, out, _ = _call(h.S, "DELETE", f"/users/me/identities/{other.id}")
    assert status == 200 and h.identities() == [], out


def test_an_identity_whose_provider_refused_or_lapsed_is_not_unlinked_by_its_owner(monkeypatch):
    """Unlinking would end the provider's say over the account's keys and credentials: refused while the provider's
    refusal stands or its window has lapsed, whatever the provider's state; allowed once the person signed in again."""
    from datetime import timedelta
    alice, p = _user(), _provider(policy=ONE_STEP, label="Contoso")
    identity = _identity(alice, p, refused_at=datetime.utcnow())
    h = Harness(monkeypatch, [alice], [p], identities=[identity])
    for state in ("enabled", "disabled"):
        p.state = state
        status, out, _ = _call(h.S, "DELETE", f"/users/me/identities/{identity.id}")
        assert status == 409 and out["detail"]["reason"] == "sso_freshness_lapsed", out
        # Refused whatever the provider's state; what is said to unblock it is what can: while the provider is
        # on, a sign-in it admits or an administrator's lift; turned off, an administrator's unlink.
        assert ("ask an administrator to lift the hold" if state == "enabled" else
                "Ask an administrator to unlink it for you.") in out["detail"]["message"]
    p.state = "enabled"
    identity.refused_at, identity.last_sign_in_at = None, datetime.utcnow() - timedelta(days=31)
    status, out, _ = _call(h.S, "DELETE", f"/users/me/identities/{identity.id}")
    assert status == 409 and out["detail"]["message"] == "Sign in through Contoso again before you unlink it."
    assert len(h.identities()) == 1
    identity.last_sign_in_at = datetime.utcnow()
    status, out, _ = _call(h.S, "DELETE", f"/users/me/identities/{identity.id}")
    assert status == 200 and h.identities() == []


def test_a_handover_the_providers_refusal_overtook_is_not_redeemed(monkeypatch):
    """An admitted callback mints a one-time code; the provider then refuses the person at another callback. The code
    is answered as unknown: the refusal ends the sign-ins under way. A refusal made before an admitted callback is
    answered by it, as before."""
    from datetime import timedelta
    alice, p = _user(), _provider()
    identity = _identity(alice, p, refused_at=None)
    h = Harness(monkeypatch, [alice], [p], identities=[identity])
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state)
    assert location.startswith("/#sso="), location
    identity.refused_at = datetime.utcnow() + timedelta(seconds=1)
    status, body = h.finish(location)
    assert status == 401, body
    # Refused earlier, admitted since: the admitted sign-in finishes and answers the refusal.
    identity.refused_at = datetime.utcnow() - timedelta(minutes=5)
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state)
    status, body = h.finish(location)
    assert status == 200, body
    assert identity.last_sign_in_at is not None and identity.last_sign_in_at > identity.refused_at


@pytest.mark.parametrize("ahead, refused", [(30, False), (90, True), (7 * 86400, True)])
def test_a_provider_sign_in_time_that_has_not_come_yet_is_refused_beyond_the_skew(monkeypatch, ahead, refused):
    """The provider's own sign-in time feeds the rules that read the provider's standing, so one that lies ahead of
    now by more than the skew every token check allows is refused at the callback, with a reason that names the
    clock. Within the skew it is a clock a few seconds fast, and the sign-in goes on."""
    alice, p = _user(), _provider()
    identity = _identity(alice, p)
    h = Harness(monkeypatch, [alice], [p], identities=[identity])
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    h.claims_override = {"auth_time": int(time.time()) + ahead}
    status, location, _ = h.callback(p, state, iss=ISSUER)
    if not refused:
        assert status == 302 and location.startswith("/#sso="), location
        return
    assert location == "/#sso-error=provider_clock_ahead", location
    assert identity.last_sign_in_at is None and all(a[0] != "login_success" for a in h.audits)
    assert any(a[0] == "sso_sign_in_refused" and a[2].get("reason") == "provider_clock_ahead" for a in h.audits), h.audits
    from app.services import sso_sign_in as sso
    assert "clock" in sso.REASON_TEXTS["provider_clock_ahead"]


def test_a_refusal_that_met_an_account_is_recorded_under_it(monkeypatch):
    """A leaver's account is turned off and its identity stays linked. They sign in through the provider and are
    refused. The record of that is the account's, as a wrong password for it is: an administrator who looks for
    the person finds that they tried to come back. A refusal that met no account names nobody."""
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    alice.is_active = False
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state)
    assert location == "/#sso-error=account_disabled", location
    assert ("sso_sign_in_refused", "alice") in h.audit_who
    del h.audit_who[:]
    h.claims_override = {"sub": "somebody-the-vault-does-not-know"}
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state)
    assert location == "/#sso-error=no_account", location
    assert h.audit_who == [("sso_sign_in_refused", None)]


def test_a_rooms_guest_kept_out_for_want_of_a_place_is_told_so_and_recorded_under_their_account(monkeypatch):
    """A room's guest whose provider's groups would make them one of the vault's own, with no user place left under
    the plan: the callback refuses the sign-in in words for someone who has an account (not "cannot take another
    account"), and records the refusal under the guest's account, as every refusal that met an account is.
    Mutations: the refusal without the account, the words of a new account's refusal: caught."""
    from fastapi import HTTPException
    from app.core import host_accounts
    from app.services import sso_groups
    from app.services import sso_sign_in as sso
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p], identities=[_identity(alice, p)])

    def applied(db, row, user, answer):
        user._takes_a_place = True          # the groups made a room's guest one of the vault's own
        return types.SimpleNamespace(changed=True, role_change=("external", "user"))
    monkeypatch.setattr(sso_groups, "apply", applied)

    def full(db, **kw):
        raise HTTPException(status_code=400, detail="full") from host_accounts.NoPlace(1, 1, 0, 1)
    monkeypatch.setattr(h.S, "_enforce_user_cap", full)
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state)
    assert location == f"/#sso-error={sso.GUEST_WITHOUT_A_PLACE}", location
    assert [who for who in h.audit_who if who[0] == "sso_sign_in_refused"] == [("sso_sign_in_refused", "alice")]
    assert [a[2] for a in h.audits if a[0] == "sso_sign_in_refused"][0].get("reason") == sso.GUEST_WITHOUT_A_PLACE
    words = sso.reason_text(sso.GUEST_WITHOUT_A_PLACE)
    assert "no place left" in words and "another account" not in words and words != sso.reason_text(sso.ACCOUNT_LIMIT)


def test_a_sign_in_whose_account_is_being_changed_goes_back_to_the_page_as_busy(monkeypatch):
    """The groups wait for the account's turn, and refuse when it does not come: said on the sign-in page as every
    refusal is, not as an error of the server. Mutation: the groups applied outside the refusals' way out."""
    from app.services import sso_groups
    from app.services import sso_sign_in as sso
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p], identities=[_identity(alice, p)])

    def applied(db, row, user, answer):
        raise sso.Refusal(sso.BUSY, sso.ACCOUNT_BUSY)
    monkeypatch.setattr(sso_groups, "apply", applied)
    _status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state)
    assert (status, location) == (302, f"/#sso-error={sso.BUSY}")


REFUSALS = ("login_failure", "sso_sign_in_refused", "sso_flow_refused")


def test_a_sign_in_refused_at_the_callback_is_counted_as_a_failed_sign_in(monkeypatch):
    """A sign-in through a provider that the callback refused leaves one row, and it is the attempt's failure: the
    Activity page counts it among the failed sign-ins, with the wrong passwords."""
    from app.services.activity_summary import SIGN_IN_OUTCOMES
    h, alice, root, p, identity, callback_with = _refusal_world(monkeypatch)
    assert callback_with(groups=["sales"]) == "/#sso-error=restricted"
    refused = [(a[0], a[2].get("purpose"), a[2].get("reason")) for a in h.audits if a[0] in REFUSALS]
    assert refused == [("sso_sign_in_refused", "sign_in", "restricted")], h.audits
    assert SIGN_IN_OUTCOMES.get("sso_sign_in_refused") == "failed"


def test_a_link_refused_at_the_callback_is_recorded_apart_from_the_failed_sign_ins(monkeypatch):
    """A link is asked for by somebody already signed in. Refused at the callback (here the provider's answer told
    of a sign-in three days old, not a fresh one), its row names the link and is recorded under an action of its
    own, which the count of failed sign-ins leaves out."""
    from app.core import audit_catalog
    from app.services.activity_summary import SIGN_IN_OUTCOMES
    alice = _user()
    p = _provider(last_test={"outcome": "ok", "auth_time_present": True})
    h = Harness(monkeypatch, [alice], [p])
    status, out = h.start_link(p)
    assert status == 200, out
    state, _ = h.state_of(out["authorization_url"])
    h.claims_override = {"auth_time": int(time.time()) - 3 * 86400}
    status, location, _ = h.callback(p, state)
    assert location == "/#sso-error=reauth_stale", location
    refused = [(a[0], a[2].get("purpose"), a[2].get("reason")) for a in h.audits if a[0] in REFUSALS]
    assert refused == [("sso_flow_refused", "link", "reauth_stale")], h.audits
    assert ("sso_flow_refused", "alice") in h.audit_who and h.identities() == []
    assert "sso_flow_refused" not in SIGN_IN_OUTCOMES
    assert audit_catalog.lookup("sso_flow_refused").category == "sign_in"


def test_the_record_of_a_sign_in_says_which_provider_it_came_through():
    """What the audit log keeps of a successful sign-in: through a provider, the provider, what was proved here
    beside it (nothing, where the provider's sign-in was all of it) and whether the provider's own second factor
    stood in for the vault's. A sign-in through no provider says nothing of one."""
    from app.services.audit_logger import AuditLogger
    logged = []
    log = AuditLogger.__new__(AuditLogger)
    log.log_action = lambda **kw: logged.append(kw)
    user = types.SimpleNamespace(id=uuid.uuid4(), username="alice")
    log.log_login_success(user, "203.0.113.9", methods=[], provider_id="p-1", provider_mfa=True)
    log.log_login_success(user, "203.0.113.9", methods=["totp"], provider_id="p-1")
    log.log_login_success(user, "203.0.113.9", methods=["pwd"])
    log.log_login_success(user, "203.0.113.9")
    shown = [{k: v for k, v in row["details"].items() if k != "timestamp"} for row in logged]
    assert shown == [{"is_temporary": False, "methods": [], "provider_id": "p-1", "provider_mfa": True},
                     {"is_temporary": False, "methods": ["totp"], "provider_id": "p-1", "provider_mfa": False},
                     {"is_temporary": False, "methods": ["pwd"]},
                     {"is_temporary": False}]
    assert all(row["action"] == "login_success" and row["user"] is user for row in logged)


@pytest.mark.parametrize("fault, reason", [("the provider's error", "provider_error"), ("a token refused", "provider_error"),
                                             ("a token that is another sign-in's", "nonce_mismatch"),
                                             ("another issuer in the answer", "issuer_mismatch")])
def test_a_test_sign_in_that_does_not_pass_comes_back_as_a_test_and_is_written_and_recorded(monkeypatch, fault, reason):
    """An administrator tests a provider whose settings are wrong. The refusal used to come back as a person's
    reason ("contact your administrator"), nothing was written, and the provider went on showing its last test.
    It comes back as a test's answer: claimed by the tab that started it, written on the provider as a test that
    did not pass, recorded as a failure, and said in words for the one who can change the settings."""
    from app.core import sso_state
    from app.services import sso_sign_in as sso
    root, p = _user("root", role="admin"), _provider(state="tested")
    h = Harness(monkeypatch, [root], [p])
    h.current_user = root
    url = sso.start(p, purpose=sso_state.TEST, source="s", client_ip="203.0.113.9", verifier_hash=_h("test-tab"),
                    user_id=root.id, session_hash="sess-hash")
    state, _ = h.state_of(url)
    kwargs, code = {}, "c0de"
    if fault == "the provider's error":
        kwargs, code = {"error": "access_denied"}, None
    elif fault == "a token refused":
        h.token_answer = {"error": "invalid_client"}
    elif fault == "a token that is another sign-in's":
        h.claims_override = {"nonce": "other"}
    else:
        kwargs = {"iss": "https://evil.example.com"}
    status, location, _ = h.callback(p, state, code=code, **kwargs)
    assert status == 302 and location.startswith("/#sso-test="), location
    assert p.last_test is None                                    # nothing written at the callback
    # Another tab cannot claim it; the tab that started the test does.
    assert h.finish_test(p, location, verifier="other")[0] == 409 and p.last_test is None
    url = sso.start(p, purpose=sso_state.TEST, source="s", client_ip="203.0.113.9", verifier_hash=_h("test-tab"),
                    user_id=root.id, session_hash="sess-hash")
    state, _ = h.state_of(url)
    status, location, _ = h.callback(p, state, code=code, **kwargs)
    status, out = h.finish_test(p, location)
    assert status == 200 and out["tested"] is False, out
    summary = out["summary"]
    assert summary["outcome"] == reason and summary["tester"] == "root" and summary["at"].endswith("Z")
    assert summary["message"] == sso.TEST_FAILED_TEXTS[reason] and "config" not in summary
    assert "contact your administrator" not in summary["message"].lower()
    # Written on the provider, with the connection it was run with; such a test does not let it be turned on.
    from app.services import sso_providers
    assert p.last_test["outcome"] == reason and p.last_test["config"] == sso_providers.fingerprint(p)
    assert sso_providers.tested(p) is False
    assert sso_providers.public(h.db, p)["last_test"]["message"] == sso.TEST_FAILED_TEXTS[reason]
    # Recorded as a test that failed, by the administrator who ran it.
    tested = [a for a in h.audits if a[0] == "sso_provider_tested"]
    assert tested == [("sso_provider_tested", "failure", {"provider_id": str(p.id), "purpose": "test", "outcome": reason})]
    assert ("sso_provider_tested", "root") in h.audit_who


def test_a_persons_refusal_still_comes_back_as_its_reason_and_a_tests_sentences_are_an_administrators(monkeypatch):
    """Only a test is answered as a test. A sign-in, a link and a confirmation that are refused go back with the
    reason, as before. Every reason a test can be refused for has words for an administrator."""
    from app.core import sso_state
    from app.services import oidc_client as oc
    from app.services import sso_sign_in as sso
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p])
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state, code=None, error="access_denied")
    assert location == "/#sso-error=provider_error"
    status, out = h.start_link(p)
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state, code=None, error="access_denied")
    assert location == "/#sso-error=provider_error"
    for code in (oc.PROVIDER_ERROR, oc.ISSUER_MISMATCH, oc.TOKEN_INVALID, oc.NONCE_MISMATCH, oc.ENDPOINT_REFUSED,
                 oc.TEMPORARILY_UNAVAILABLE, oc.DISCOVERY_INVALID, oc.SIGNING_KEY_TOO_SHORT):
        said = sso.test_failure_text(code)
        assert said == sso.TEST_FAILED_TEXTS[code] and said != sso.reason_text(code)
        assert "contact your administrator" not in said.lower() and "your organisation" not in said.lower()
    # A provider whose signing key is too short fails every sign-in: the administrator is told that it is the
    # key, and where it is replaced, not to enter the client secret again. The person is told whom to tell.
    short = sso.test_failure_text(oc.SIGNING_KEY_TOO_SHORT)
    assert "an RSA key shorter than 2048 bits" in short and "replaced at the provider" in short
    assert "secret" not in short and "client id" not in short
    assert sso.reason_text(oc.SIGNING_KEY_TOO_SHORT) == (
        "Your organisation's sign-in signs its answers with a key this vault does not accept. Tell your "
        "administrator.")
    # At the provider's logout it is a token that fails validation, as one with a wrong signature is: sent again,
    # it is refused again.
    from app.api import sso_router as _router
    assert _router.TOKEN_REFUSALS == frozenset({oc.TOKEN_INVALID, oc.ISSUER_MISMATCH, oc.SIGNING_KEY_TOO_SHORT})
    # A reason with no sentence of its own is still said as a failed test.
    assert sso.test_failure_text(sso.PROVIDER_DISABLED) == "The test sign-in did not pass: " + sso.reason_text(sso.PROVIDER_DISABLED)
    # A state with nobody to hand the answer to (no account named) goes back as a reason.
    from app.api import sso_router
    login = types.SimpleNamespace(purpose=sso_state.TEST, extras={}, user_id=None, provider_id=str(p.id),
                                  session_hash="s", verifier_hash=_h("t"))
    assert sso_router._refused_at_the_callback(h.db, login, p, "provider_error").headers["location"] == "/#sso-error=provider_error"
    assert sso_router._refused_at_the_callback(h.db, None, p, "state_unknown").headers["location"] == "/#sso-error=state_unknown"
    login.user_id = str(alice.id)
    assert sso_router._refused_at_the_callback(h.db, login, None, "provider_disabled").headers["location"] == "/#sso-error=provider_disabled"
    # The store down: the reason, as before.
    monkeypatch.setattr(sso_state, "store_handover", lambda record: (_ for _ in ()).throw(sso_state.Unavailable("down")))
    assert sso_router._refused_at_the_callback(h.db, login, p, "provider_error").headers["location"] == "/#sso-error=provider_error"


def test_the_settings_page_shows_a_failed_test_as_its_sentence():
    from pathlib import Path
    page = (Path(__file__).resolve().parents[1] / "static" / "js" / "settings-sso.js").read_text(encoding="utf-8")
    block = page[page.index("function testSummary(provider) {"):page.index("function connectionPage(provider) {")]
    assert block.index("if (last.outcome !== 'ok') {") < block.index("const list = _el('ul', 'text-sm');")
    assert "last.message || 'The test sign-in did not pass.'" in block


def test_a_link_from_the_profile_that_meets_the_identity_linked_by_address_makes_it_the_owners(monkeypatch):
    """The owner links the provider under Your account. While they are at the provider, a sign-in there puts the
    same identity on the account by its address. The owner's link finds it and makes it theirs: left as the
    provider's, the link they had just made themselves stayed one click to remove, and the provider's second
    factor went on not counting. An identity linked by address that the owner did not link stays as it is."""
    from app.core.models import ExternalIdentity
    from app.services import sso_sign_in as sso
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p])
    status, out = h.start_link(p)
    state, _ = h.state_of(out["authorization_url"])
    status, location, _ = h.callback(p, state)
    assert location.startswith("/#sso-linked=")
    by_address = _identity(alice, p, linked_by="email")
    h.db.rows_of(ExternalIdentity).append(by_address)
    status, body = h.finish_link(location)
    assert status == 200, body
    assert h.identities() == [by_address] and by_address.linked_by == "self"
    # The rule, asked directly: only the owner's own link adopts, and only an identity linked by address.
    answer = types.SimpleNamespace(issuer=by_address.issuer, subject=by_address.subject, tenant_id=None, email=None,
                                   display_name=None)
    monkeypatch.setattr(sso, "decide_in_the_accounts_turn", lambda db, user: None)
    monkeypatch.setattr(sso, "_password_less_refusal", lambda db, row, user: None)
    for was, by, becomes in (("email", "email", "email"), ("email", "invitation", "email"), ("jit", "self", "jit"),
                             ("email", "self", "self")):
        by_address.linked_by = was
        assert sso.link_identity(h.db, p, alice, answer, linked_by=by) is by_address
        assert by_address.linked_by == becomes, (was, by)


# What each reads: the person ("your") the provider as its button names it, the administrators ("its") by its name.
# Alice holds a password and no passkey: the password alone is named.
_TO_THE_PERSON = dict(whose="your", Stops="Your password", you="you", who="Contoso",
                      other="Fabrikam", off=", which is turned off on this vault now: ask your administrator")
_TO_THE_ADMINISTRATORS = dict(whose="its", Stops="Its password", you="it", who="contoso",
                              other="fabrikam",
                              off=", which is turned off: turn it on, or unlink the identity, to end the pause")


@pytest.mark.parametrize("state, said", [
    ("signed in yesterday",
     "{whose} SSH keys, temporary credentials and devices work again. {Stops} signs {you} in again."),
    ("days run out, the provider on and closing the other ways in",
     "{whose} time to sign in through {who} has run out as well, so {whose} SSH keys, temporary credentials and "
     "devices stay paused, and {whose} password signs in to nothing, until a sign-in through {who}."),
    ("days run out, the provider off",
     "{whose} time to sign in through {who} has run out as well, so {whose} SSH keys, temporary credentials and "
     "devices stay paused until a sign-in through {who}{off}. {Stops} signs {you} in again."),
    ("days run out, the provider pausing keys only",
     "{whose} time to sign in through {who} has run out as well, so {whose} SSH keys, temporary credentials and "
     "devices stay paused until a sign-in through {who}."),
    ("no days asked",
     "{whose} SSH keys, temporary credentials and devices work again. {Stops} signs {you} in again."),
    ("another provider's days run out",
     "{whose} SSH keys, temporary credentials and devices stay paused all the same: {other} still holds them, "
     "until a sign-in through it. {Stops} still signs in to nothing: {other} holds the account."),
])
def test_a_lifted_hold_says_what_still_pauses_the_accounts_keys(monkeypatch, state, said):
    """An administrator lifts a hold. The provider's days went on counting under it, and lifting it does not
    start them again: where they have run out, the keys stay paused until a sign-in through the provider (and
    the password too, where the provider closes the other ways in and is on). The person and the administrators
    were told "they work again" all the same, and nothing did. Nor do they work again while another provider of
    the account holds them; and a sign-in through a provider that is turned off is one nobody can make. Where
    the hold kept the password and passkeys from signing in, the notice says whether they do again. The person
    reads the provider as its button names it ("Contoso"), the administrators by its name ("contoso")."""
    from app.api import sso_admin_router as A
    from app.api import sso_providers_router as R
    from app.core import owner_notices
    from app.services import sso_freshness as F
    root, alice = _user("root", role="admin"), _user()
    long_ago, yesterday = datetime.utcnow() - timedelta(days=60), datetime.utcnow() - timedelta(days=1)
    policy = {"signed in yesterday": {}, "days run out, the provider on and closing the other ways in": {},
              "days run out, the provider off": {},
              "days run out, the provider pausing keys only": {"sso_lapse_ends_sign_in": False},
              "no days asked": {"sso_freshness_days": 0}, "another provider's days run out": {}}[state]
    p = _provider(state="disabled" if state == "days run out, the provider off" else "enabled", policy=policy,
                  label="Contoso")
    signed_in = yesterday if state in ("signed in yesterday", "another provider's days run out") else long_ago
    identity = _identity(alice, p, last_sign_in_at=signed_in, refused_at=datetime.utcnow())
    providers, identities = [p], [identity]
    if state == "another provider's days run out":
        q = _provider(name="fabrikam", label="Fabrikam")
        providers.append(q)
        identities.append(_identity(alice, q, subject="s-fabrikam", last_sign_in_at=long_ago))
    h = Harness(monkeypatch, [root, alice], providers, identities=identities)
    monkeypatch.setattr(A, "_step_up", lambda db, user, request: None)
    told, noticed, titles = [], [], []
    monkeypatch.setattr(R, "_tell_administrators", lambda by, title, body: told.append(body))
    monkeypatch.setattr(owner_notices, "notify_in_transaction",
                        lambda db, ids, *, title, body, ntype, target: noticed.append(body) or titles.append(title))
    status, body, _ = _call(h.S, "POST", f"/admin/sso/identities/{identity.id}/clear-refusal")
    assert status == 200 and body == {"cleared": True} and identity.refused_at is None
    # The vault keeps the date of a refusal or a hold, not which of the two it was (a hold is the vault's own, written
    # when the provider was turned off or was to be removed after the days had run out): neither notice says the
    # provider refused the person.
    assert titles == ["An administrator lifted a sign-in refusal or hold"]
    assert noticed == ["root lifted the refusal or hold Contoso had on your account: " + said.format(**_TO_THE_PERSON)]
    assert told == ["root lifted the refusal or hold contoso had on alice: " + said.format(**_TO_THE_ADMINISTRATORS)]
    assert "recorded" not in noticed[0] and "recorded" not in told[0]
    # What the sentence says is what holds: the keys are paused exactly where it says they stay paused.
    assert (F.lapsed(h.db, alice.id) is not None) is ("stay paused" in noticed[0])
    assert (F.held_to_a_provider(h.db, alice) is not None) is ("in to nothing" in noticed[0])


def test_a_failed_test_on_a_provider_that_is_on_keeps_what_the_last_passing_test_established(monkeypatch):
    """Contoso is on, and the accounts that sign in only through it depend on it. An administrator runs a test
    sign-in to read a group's exact name, and cancels at the provider. The failure's summary replaced the passing
    one, and with it went the fact that Contoso says when it signed a person in: it confirmed nobody any more,
    and a link through it took a sign-in from a session the provider already had. Until someone ran a passing
    test. The failed test is recorded and still keeps the provider from being turned on; what the passing test
    established about the provider stays while the connection is the same."""
    from datetime import timezone
    from app.core import sso_state
    from app.services import oidc_client as oc
    from app.services import sso_providers
    from app.services import sso_sign_in as sso
    root, p = _user("root", role="admin"), _provider(state="enabled")
    passed = {"outcome": "ok", "at": "2026-11-01T10:00:00Z", "tester": "root", "auth_time_present": True,
              "groups": ["finance", "staff"], "config": sso_providers.fingerprint(p)}
    p.last_test = dict(passed)
    h = Harness(monkeypatch, [root], [p])
    assert sso.reauth_offered(p) is True and sso_providers.tested(p) is True
    url = sso.start(p, purpose=sso_state.TEST, source="s", client_ip="203.0.113.9", verifier_hash=_h("test-tab"),
                    user_id=root.id, session_hash="sess-hash")
    state, _ = h.state_of(url)
    status, location, _ = h.callback(p, state, code=None, error="access_denied")      # cancelled at the provider
    status, out = h.finish_test(p, location)
    assert status == 200 and out["tested"] is False and out["summary"]["outcome"] == oc.PROVIDER_ERROR, out
    # Recorded as failed, by its tester and its moment; a provider is still not turned on with it.
    assert p.last_test["outcome"] == oc.PROVIDER_ERROR and p.last_test["at"] != passed["at"]
    assert sso_providers.tested(p) is False
    # What the passing test established stands: confirmations are offered, and a link's sign-in is judged.
    assert p.last_test["auth_time_present"] is True and p.last_test["groups"] == ["finance", "staff"]
    assert sso.reauth_offered(p) is True
    stale = types.SimpleNamespace(auth_time=datetime.now(timezone.utc) - timedelta(days=3))
    with pytest.raises(sso.Refusal):
        sso.link_freshness_refusal(p, stale)
    # A second failure in a row keeps it too.
    again = sso.keeping_what_a_passing_test_established(sso.failed_test_summary(p, "root", oc.TOKEN_INVALID), p.last_test)
    assert again["outcome"] == oc.TOKEN_INVALID and again["auth_time_present"] is True and again["groups"] == ["finance", "staff"]


def test_what_a_failed_test_keeps_and_what_it_does_not():
    from app.services import sso_sign_in as sso
    failed = {"outcome": "provider_error", "at": "now", "tester": "root", "message": "m", "config": "c-1"}
    passed = {"outcome": "ok", "at": "then", "tester": "ann", "auth_time_present": True, "groups": ["g"],
              "mfa_trusted": True, "config": "c-1"}
    kept = sso.keeping_what_a_passing_test_established(failed, passed)
    assert kept == {**failed, "auth_time_present": True, "groups": ["g"]}        # nothing else of the earlier test
    # Run with another connection: nothing is known of the provider as it is set up now.
    assert sso.keeping_what_a_passing_test_established(failed, {**passed, "config": "c-0"}) == failed
    assert sso.keeping_what_a_passing_test_established({**failed, "config": None}, {**passed, "config": None}) == {
        **failed, "config": None}
    # No test before, or a record that is no summary: the failure as it is.
    for nothing in (None, {}, "ok", []):
        assert sso.keeping_what_a_passing_test_established(failed, nothing) == failed
    # A passing test is written as it is: it establishes these itself (here, that the provider sends no time).
    fresh = {"outcome": "ok", "at": "now", "auth_time_present": False, "groups": [], "config": "c-1"}
    assert sso.keeping_what_a_passing_test_established(fresh, passed) == fresh
    # An earlier test that established nothing gives nothing.
    assert sso.keeping_what_a_passing_test_established(failed, {"outcome": "token_invalid", "config": "c-1"}) == failed
    assert sso.ESTABLISHED_BY_A_PASSING_TEST == ("auth_time_present", "groups")


def test_a_lock_wait_at_the_providers_return_goes_back_to_the_sign_in_page_as_busy(monkeypatch):
    """The browser comes back from the provider, and a statement of the callback waits for a lock for longer than
    a request waits (a demotion by a group mapping takes an account's turn). The application's answer for that is
    JSON with a wait: the person looked at a page of JSON where the sign-in page should be, and a reload said the
    sign-in is unknown, because its state was spent. A navigation goes back to the sign-in page with the reason."""
    from sqlalchemy.exc import OperationalError
    from app.services import sso_sign_in as sso
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    status, out = h.start(p)
    state, _ = h.state_of(out["authorization_url"])

    class Waited(Exception):
        pgcode = "55P03"

    def waits_too_long(*a, **kw):
        raise OperationalError("SELECT pg_advisory_xact_lock(1, 2)", {}, Waited())
    monkeypatch.setattr(sso, "verified_answer", waits_too_long)
    status, location, _ = h.callback(p, state)
    assert status == 302 and location == "/#sso-error=busy", (status, location)
    assert sso.reason_text("busy") == "Signing in is busy right now. Try again in a moment."
