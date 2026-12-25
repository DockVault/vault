"""What a session signed in through a provider remembers and the provider's logouts (app/services/sign_in.py
_record_provider_session, app/api/sso_router.py backchannel_logout, app/services/sso_sign_in.py provider_logout_url):
the row written at the sign-in with the provider's session id and subject (the ID token encrypted only when the
provider logout option is on), also for an administrator who adds the password; a back-channel logout token ending
the sessions it names by sid, else by subject, and no others, honoured once, every bad token the same 400; the
provider's logout address answered at the vault's sign-out when the option is on. Offline."""
import jwt
import time
import types
import uuid
from datetime import datetime, timedelta

import pytest

from _bare_api_env import set_bare_api_env
from test_oidc_client import CLIENT, ISSUER
from test_sso_resolution import Resolving, _sign_in
from test_sso_sign_in import _call, _claims, _identity, _provider, _user

pytestmark = pytest.mark.unit


class Sessions(Resolving):
    """The resolution harness plus the session rows a provider sign-in writes, and sessions revoked observed."""

    def __init__(self, monkeypatch, users, providers, identities=(), **kw):
        super().__init__(monkeypatch, users, providers, identities=identities, **kw)
        S = self.S
        from app.core import security
        from app.core.models import SsoSession
        self.db.tables.setdefault(SsoSession, [])
        monkeypatch.setattr(security, "encrypt_secret", lambda value: "enc:" + value)
        monkeypatch.setattr(security, "decrypt_secret",
                            lambda value, purpose: value[4:] if value.startswith("enc:") else "s3cret")
        # The strict reader opens what the stand-in above sealed, and anything else as the real one does.
        strict = security.decrypt_secret_strict
        monkeypatch.setattr(security, "decrypt_secret_strict",
                            lambda value, purpose, **kw: (value[4:] if value.startswith("enc:")
                                                          else strict(value, purpose, **kw)))
        self.revoked = []
        real = S._revoke_sessions

        def revoke(db, **kw):
            self.revoked.append(kw)
            return real(db, **kw)
        monkeypatch.setattr(S, "_revoke_sessions", revoke)
        monkeypatch.setattr(S, "_force_close_after_commit", lambda db, payload, *a, **kw: None)
        # The password door's turn-taking and lockouts need the database; the memory store has none.
        from app.core import sign_in_lockout
        for name, answer in (("take_turn", None), ("release_expired", 0), ("lock_in_force", None), ("count_at_limit", None),
                             ("end_administrators_open_locks", 0), ("clear_after_success", None), ("phantom_attempt", None)):
            monkeypatch.setattr(sign_in_lockout, name, lambda *a, _answer=answer, **k: _answer)
        # The memory store sets no column defaults: rows get the id and the session its active flag as the
        # database would.
        from app.core.models import ActiveSession
        real_add = self.db.add

        def add(obj):
            if getattr(obj, "id", "no-id-column") is None:
                obj.id = uuid.uuid4()
            if isinstance(obj, ActiveSession) and obj.is_active is None:
                obj.is_active = True
            if isinstance(obj, ActiveSession) and getattr(obj, "revoked", None) is None:
                obj.revoked = False
            real_add(obj)
        self.db.add = add

    def sso_sessions(self):
        from app.core.models import SsoSession
        return self.db.rows_of(SsoSession)

    def active_sessions(self):
        from app.core.models import ActiveSession
        return self.db.rows_of(ActiveSession)

    def logout(self, provider, token):
        return _form(self.S, f"/auth/sso/{provider.id}/backchannel-logout", {"logout_token": token})

    def logout_token(self, **claims):
        now = time.time()
        body = {"iss": ISSUER, "aud": CLIENT, "iat": int(now), "exp": int(now) + 120, "jti": uuid.uuid4().hex,
                "events": {"http://schemas.openid.net/event/backchannel-logout": {}}}
        body.update(claims)
        return self.signer.token({k: v for k, v in body.items() if v is not ...})


def _form(S, path, fields):
    """A form post, as a provider sends a back-channel logout."""
    import json
    from urllib.parse import urlencode
    from _async_run import run_coroutine
    out = {}

    async def _drive():
        payload = urlencode(fields).encode()
        hdrs = [(b"content-type", b"application/x-www-form-urlencoded"), (b"content-length", str(len(payload)).encode())]
        scope = {"type": "http", "http_version": "1.1", "method": "POST", "path": path, "raw_path": path.encode(),
                 "query_string": b"", "headers": hdrs, "client": ("203.0.113.9", 1234), "server": ("testserver", 80),
                 "scheme": "https"}
        chunks = []

        async def receive():
            return {"type": "http.request", "body": payload, "more_body": False}

        async def send(msg):
            if msg["type"] == "http.response.start":
                out["status"] = msg["status"]
                out["headers"] = dict(msg.get("headers") or [])
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))
        await S.app(scope, receive, send)
        raw = b"".join(chunks)
        try:
            out["body"] = json.loads(raw or b"null")
        except ValueError:
            out["body"] = raw.decode("utf-8", "replace")
    run_coroutine(_drive(), timeout=30)
    # Whatever the answer to a provider's logout says, nothing between the provider and the vault keeps it: the
    # server marks every answer of the API so, and this route's answers are held to it one by one.
    kept = [part.strip() for part in out["headers"].get(b"cache-control", b"").decode().split(",")]
    assert "no-store" in kept, (path, out["status"], out["headers"])
    return out["status"], out["body"]


def _signed_in(h, p, **claims):
    location, _ = _sign_in(h, p, **claims)
    assert location.startswith("/#sso="), location
    status, body = h.finish(location)
    assert status == 200, body
    return body


# --------------------------------------------------------------------------- the session's record

def test_a_provider_sign_in_remembers_the_providers_session_and_subject(monkeypatch):
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    _signed_in(h, p, sid="idp-session-1")
    (session,) = h.active_sessions()
    (record,) = h.sso_sessions()
    assert record.session_id == session.id and record.provider_id == p.id
    assert record.idp_sid == "idp-session-1" and record.idp_sub == "subject-1" and record.auth_time is not None
    assert record.id_token_enc is None                              # the provider logout option is off: no token kept
    # With the option on, the ID token is kept encrypted, never plain.
    p.policy = {"sso_idp_logout": True}
    _signed_in(h, p, sid="idp-session-2")
    second = [r for r in h.sso_sessions() if r.idp_sid == "idp-session-2"][0]
    assert second.id_token_enc.startswith("enc:eyJ") and "." in second.id_token_enc
    # Nothing of it in the one-time code store but the encrypted token.
    for key, value in h.redis.rows.items():
        if key.startswith("signin:code:"):
            assert "eyJ" not in value or "enc:eyJ" in value


@pytest.mark.parametrize("names_one", [True, False], ids=["an-address", "none"])
@pytest.mark.parametrize("none_kept", [True, False], ids=["keeps-none", "as-shipped"])
def test_a_token_that_names_an_address_is_not_kept_where_none_may_be(monkeypatch, none_kept, names_one):
    """A provider can be told to put into its ID token where the person signed in from, and the token is kept with the
    session for the provider's own sign-out. There a mark takes its place; any other token is kept as before."""
    from app.core.config import settings
    monkeypatch.setattr(settings, "keep_no_addresses", none_kept)
    alice, p = _user(), _provider(policy={"sso_idp_logout": True})
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    claims = {"ipaddr": "203.0.113.77"} if names_one else {}
    location, _ = _sign_in(h, p, sid="s-1", **claims)
    waiting = [v for k, v in h.redis.rows.items() if k.startswith("signin:code:")]
    assert waiting and any("enc:eyJ" in v for v in waiting) is not (none_kept and names_one), "the one-time code's too"
    assert h.finish(location)[0] == 200
    (record,) = h.sso_sessions()
    if none_kept and names_one:
        assert record.id_token_enc == "enc:-"
    else:
        assert record.id_token_enc.startswith("enc:eyJ")


@pytest.mark.parametrize("names_one", [True, False], ids=["an-address", "none"])
def test_a_token_that_waited_over_the_switch_is_looked_at_again_as_it_is_kept(monkeypatch, names_one):
    """The vault is started again with the setting on while somebody's sign-in is under way: the removal may have been
    over for a moment when the token comes to the database."""
    from app.core.config import settings
    monkeypatch.setattr(settings, "keep_no_addresses", False)
    alice, p = _user(), _provider(policy={"sso_idp_logout": True})
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    location, _ = _sign_in(h, p, sid="s-1", **({"ipaddr": "203.0.113.77"} if names_one else {}))
    monkeypatch.setattr(settings, "keep_no_addresses", True)
    assert h.finish(location)[0] == 200
    (record,) = h.sso_sessions()
    assert record.id_token_enc == "enc:-" if names_one else record.id_token_enc.startswith("enc:eyJ")


@pytest.mark.parametrize("address", ["203.0.113.77", "2001:db8:aa:bb::77", "::ffff:203.0.113.77"])
@pytest.mark.parametrize("before", ["\n", "\t", "\u00a0", "\uff08", "\u756a", " ", "("],
                         ids=["line-break", "tab", "hard-space", "full-width-bracket", "japanese", "space", "bracket"])
def test_a_token_whose_sentence_names_an_address_is_not_kept(monkeypatch, before, address):
    """A claim may be a sentence, in any language. Mutation: the claims turned into JSON before the search, where a line
    break is written "\\n" and a hard space "\\u00a0", and the pattern knowing no escapes: caught."""
    from app.core.config import settings
    from app.services.sso_sign_in import NO_HINT, hint_to_keep
    monkeypatch.setattr(settings, "keep_no_addresses", True)

    def token(**claims):
        return jwt.encode({"iss": "https://203.0.113.1/idp", "aud": "203.0.113.2", **claims}, None, algorithm="none")
    said = f"Last sign-in{before}{address}\nChrome"
    assert hint_to_keep(token(note=said)) == NO_HINT
    assert hint_to_keep(token(seen=[{"where": said}])) == NO_HINT
    assert hint_to_keep(token(**{said: 1})) == NO_HINT
    other = token(note=f"Last sign-in{before}Chrome/131.0.0.0")
    assert hint_to_keep(other) == other, "the provider's own address and this vault's are no person's"


def test_the_providers_session_is_remembered_in_the_commit_that_writes_the_session(monkeypatch):
    """A turn-off of the provider, and a logout the provider sends, find the sessions to end by this record, and
    wait for a sign-in that is being written. So the record is written with the session, in one commit: written
    in a commit of its own after it, a session was live for a moment with nothing to find it by, which is the
    moment such a change wakes in."""
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    waiting, _ = _sign_in(h, p, sid="s-1")
    seen, commit = [], h.db.commit

    def committed():
        seen.append((len(h.active_sessions()), len(h.sso_sessions())))
        return commit()
    monkeypatch.setattr(h.db, "commit", committed)
    assert h.finish(waiting)[0] == 200
    assert (1, 1) in seen and all(sessions == records for sessions, records in seen), seen


def test_a_logout_hint_that_cannot_be_sealed_is_left_out_and_the_sign_in_is_whole(monkeypatch):
    alice, p = _user(), _provider(policy={"sso_idp_logout": True})
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    waiting, _ = _sign_in(h, p, sid="s-1")
    from app.core import security

    def no_key(value):
        raise RuntimeError("no key")
    monkeypatch.setattr(security, "encrypt_secret", no_key)
    assert h.finish(waiting)[0] == 200
    (record,) = h.sso_sessions()
    assert record.idp_sid == "s-1" and record.id_token_enc is None


def test_an_administrator_who_adds_the_password_gets_the_record_too(monkeypatch):
    root, p = _user("root", role="admin"), _provider(policy={"sso_idp_logout": True})
    h = Sessions(monkeypatch, [root], [p], identities=[_identity(root, p)])
    from app.services import auth_service as A
    monkeypatch.setattr(A, "verify_password", lambda plain, hashed: plain == "pw" and hashed == "x")
    provider_moment = int(time.time()) - 100
    location, _ = _sign_in(h, p, sid="idp-session-admin", auth_time=provider_moment)
    status, body = h.finish(location)
    assert status == 200 and body["stage"] == "password", body
    # The provider's session rides in the pre-authentication token, not in a row; the logout hint waits in the
    # store, encrypted, under the pending login.
    claims = _claims(body["pre_auth_token"])
    assert claims["idp_sid"] == "idp-session-admin" and claims["idp_auth_time"] == provider_moment
    assert abs(claims["idp_at"] - time.time()) < 60        # when the vault took the provider's answer
    assert h.sso_sessions() == []
    staged = [v for k, v in h.redis.rows.items() if k.startswith("sso:logout-hint:")]
    assert len(staged) == 1 and staged[0].startswith("enc:eyJ")
    # A wrong password leaves it for the retry.
    monkeypatch.setattr(A.AuthService, "_record_failed_login", lambda self, name, ip, user=None: None)
    status, _wrong, _ = _call(h.S, "POST", "/auth/login", {"username": "root", "password": "nope"},
                              headers={"Authorization": f"Bearer {body['pre_auth_token']}"})
    assert status == 401
    status, done, _ = _call(h.S, "POST", "/auth/login", {"username": "root", "password": "pw"},
                            headers={"Authorization": f"Bearer {body['pre_auth_token']}"})
    assert status == 200 and "access_token" in done, done
    (record,) = h.sso_sessions()
    assert record.idp_sid == "idp-session-admin" and record.idp_sub == "subject-1"
    assert record.id_token_enc.startswith("enc:eyJ")                                    # the provider's own logout works for them
    assert abs(record.auth_time.replace(tzinfo=None).timestamp() - datetime.utcfromtimestamp(provider_moment).timestamp()) < 2


# --------------------------------------------------------------------------- back-channel logout

def test_a_logout_token_ends_the_sessions_it_names_and_no_others(monkeypatch):
    alice, bob, p = _user(), _user("bob"), _provider()
    h = Sessions(monkeypatch, [alice, bob], [p], identities=[_identity(alice, p), _identity(bob, p, subject="subject-bob")])
    _signed_in(h, p, sid="s-alice-1")
    _signed_in(h, p, sid="s-alice-2")
    _signed_in(h, p, sid="s-bob", sub="subject-bob", email="bob@example.test")
    assert len(h.active_sessions()) == 3 and all(s.is_active for s in h.active_sessions())
    # By the provider's session id: that one session.
    status, body = h.logout(p, h.logout_token(sid="s-alice-1", sub="subject-1"))
    assert status == 200 and body == {}, body
    ended = [s for s in h.active_sessions() if not s.is_active]
    assert len(ended) == 1 and h.revoked[-1]["durable"] is True and h.revoked[-1]["actor_username"] == "provider logout"
    gone = [r for r in h.sso_sessions() if r.session_id == ended[0].id]
    assert gone and gone[0].idp_sid == "s-alice-1"
    assert any(a[0] == "sso_backchannel_logout" and a[1] == "success" and a[2] == {"provider_id": str(p.id), "by": "sid", "sessions": 1}
               for a in h.audits), h.audits
    # By the subject (no sid): every session of that subject at this provider, nobody else's.
    status, body = h.logout(p, h.logout_token(sub="subject-1"))
    assert status == 200
    still = [s for s in h.active_sessions() if s.is_active]
    assert len(still) == 1 and [r for r in h.sso_sessions() if r.session_id == still[0].id][0].idp_sub == "subject-bob"
    # A session of another provider with the same sid is not this provider's business.
    q = _provider(name="other")
    from app.core.models import SsoProvider
    h.db.rows_of(SsoProvider).append(q)
    from app.core.models import ExternalIdentity
    h.db.rows_of(ExternalIdentity).append(_identity(bob, q, subject="subject-bob"))
    _signed_in(h, q, sid="s-bob", sub="subject-bob", email="bob@example.test")
    before = len([s for s in h.active_sessions() if s.is_active])
    h.logout(p, h.logout_token(sid="s-bob", sub="subject-bob"))
    assert len([s for s in h.active_sessions() if s.is_active]) == before - 1
    # A token id is remembered per provider: the other provider's token with the same id is its own, not a replay.
    assert h.logout(p, h.logout_token(sid="nobody", jti="shared-id"))[0] == 200
    status, body = h.logout(q, h.logout_token(sid="s-bob", sub="subject-bob", jti="shared-id"))
    assert status == 200 and not [s for s in h.active_sessions() if s.is_active], body
    # Nothing named ends nothing: the guards that keep a provider's logout from ending every session.
    _signed_in(h, p, sid="s-alice-3")
    assert h.S._revoke_sessions(h.db, session_ids=[]) == 0 and h.S._revoke_sessions(h.db) == 0
    assert len([s for s in h.active_sessions() if s.is_active]) == 1


@pytest.mark.parametrize("spoil", ["no_token", "wrong_provider", "not_a_token", "with_nonce", "no_event", "no_sid_no_sub",
                                   "empty_sid_no_sub", "old", "replayed", "option_off", "unknown_provider", "wrong_audience",
                                   "not_an_oidc_provider"])
def test_every_bad_logout_token_is_the_same_400_and_ends_nothing(monkeypatch, spoil):
    alice, p, other = _user(), _provider(), _provider(name="other", client_id="other-client")
    h = Sessions(monkeypatch, [alice], [p, other], identities=[_identity(alice, p)])
    _signed_in(h, p, sid="s-1")
    token = h.logout_token(sid="s-1", sub="subject-1")
    target = p
    fields_token = token
    if spoil == "no_token":
        fields_token = ""
    elif spoil == "wrong_provider":
        target = other
    elif spoil == "not_a_token":
        fields_token = "not.a.token"
    elif spoil == "with_nonce":
        fields_token = h.logout_token(sid="s-1", nonce="n")
    elif spoil == "no_event":
        fields_token = h.logout_token(sid="s-1", events=...)
    elif spoil == "no_sid_no_sub":
        fields_token = h.logout_token()
    elif spoil == "empty_sid_no_sub":
        fields_token = h.logout_token(sid="")                 # an empty string names nothing
    elif spoil == "not_an_oidc_provider":
        p.kind = "saml"
    elif spoil == "old":
        fields_token = h.logout_token(sid="s-1", iat=int(time.time()) - 3600)
    elif spoil == "replayed":
        assert h.logout(p, token)[0] == 200
        _signed_in(h, p, sid="s-1")                      # a new session with the same provider session id
    elif spoil == "option_off":
        p.policy = {"sso_backchannel_logout": False}
    elif spoil == "unknown_provider":
        target = types.SimpleNamespace(id=uuid.uuid4())
    elif spoil == "wrong_audience":
        fields_token = h.logout_token(sid="s-1", aud="someone-else")
    active_before = len([s for s in h.active_sessions() if s.is_active])
    status, body = h.logout(target, fields_token)
    assert status == 400 and body == {"error": "invalid_request"}, (spoil, status, body)
    assert len([s for s in h.active_sessions() if s.is_active]) == active_before
    if spoil == "unknown_provider":
        # An address with no provider behind it is anyone's to type: answered alike, and nothing is recorded.
        assert not [a for a in h.audits if a[0] == "sso_backchannel_logout"], h.audits
    else:
        assert any(a[0] == "sso_backchannel_logout" and a[1] == "failure" for a in h.audits), h.audits
    assert all("subject-1" not in str(a[2].get("reason", "")) for a in h.audits if isinstance(a[2], dict))


def test_the_back_channel_limiter_keeps_a_bucket_per_provider_and_source_and_a_trace_of_what_it_refused(monkeypatch):
    """A bucket per source for each provider and one shared by every id with no provider behind it, failing closed; a
    known provider's refused logout recorded once per window for each source (another source's flood does not use the
    trace up), nothing written when the counter of those traces cannot be asked, nothing for an unknown id."""
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    _signed_in(h, p, sid="s-1")
    token = h.logout_token(sid="s-1", sub="subject-1")
    from app.api import sso_router
    from app.core import sign_in_lockout
    from app.core.rate_limiter import RateLimiterUnavailable, rate_limiter as RL
    source = sign_in_lockout.source_of("203.0.113.9")
    asked, noted = [], []
    real = RL.check_rate_limit
    note_down = []

    def refusing(*a, **kw):
        if kw.get("prefix") == "sso_backchannel":
            asked.append((kw.get("identifier"), kw.get("limit"), kw.get("window"), kw.get("fail_open")))
            return (False, 0, 10)
        if kw.get("prefix") == "sso_backchannel_refused":
            if note_down:
                raise RateLimiterUnavailable("down")
            noted.append((kw.get("identifier"), kw.get("limit"), kw.get("window"), kw.get("fail_open")))
            return (len(noted) == 1, 0, 10)
        return real(*a, **kw)
    monkeypatch.setattr(RL, "check_rate_limit", refusing)
    assert h.logout(p, token) == (400, {"error": "logout_failed"})
    assert h.logout(p, token) == (400, {"error": "logout_failed"})
    window = sso_router.START_WINDOW
    assert asked == [(f"{source}:{p.id}", sso_router.LOGOUT_LIMIT, window, False)] * 2 and sso_router.LOGOUT_LIMIT >= 600
    assert noted == [(f"{p.id}:{source}", 1, window, False)] * 2
    limited = [a for a in h.audits if a[0] == "sso_backchannel_logout" and a[2].get("reason") == "rate_limited"]
    assert limited == [("sso_backchannel_logout", "failure", {"provider_id": str(p.id), "reason": "rate_limited"})]
    h.logout(types.SimpleNamespace(id=uuid.uuid4()), token)
    h.logout(types.SimpleNamespace(id=uuid.uuid4()), token)
    assert [a[0] for a in asked[-2:]] == [f"{source}:unknown"] * 2 and len(noted) == 2
    # The counter of traces down: nothing is written (a flood during an outage writes no row per request).
    note_down.append(True)
    before = len(h.audits)
    assert h.logout(p, token) == (400, {"error": "logout_failed"})
    assert len(h.audits) == before


def test_a_logout_the_vault_cannot_act_on_is_a_failed_logout_not_an_invalid_token(monkeypatch):
    """Every refused logout is 400: the specification gives that status for a token that fails validation and for
    a logout that failed, and names no other. The body tells them apart. Everything the vault could not act on
    is ``logout_failed``, and its token is not spent: the state store down, the provider unreachable (and not
    asked again for a while), its address refused, its discovery no longer fitting, its keys not fetched, a
    configuration the vault cannot read, anything unexpected while verifying, every slot busy past a short wait. A
    token whose own issuer is wrong is the token's fault: ``invalid_request``. Why is in the record, each time."""
    import asyncio
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    _signed_in(h, p, sid="s-1")
    token = h.logout_token(sid="s-1", sub="subject-1")
    from app.api import sso_router
    from app.core import sso_state
    from app.services import oidc_client as oc
    from app.services import sso_sign_in as sso

    def reasons():
        return [a[2].get("reason") for a in h.audits if a[0] == "sso_backchannel_logout" and a[1] == "failure"]
    failed = (400, {"error": "logout_failed"})
    assert sso_router.LOGOUT_REFUSED == 400
    # The state store down.
    real_seen = sso_state.seen_logout_jti
    monkeypatch.setattr(sso_state, "seen_logout_jti", lambda *a, **k: (_ for _ in ()).throw(sso_state.Unavailable("down")))
    assert h.logout(p, token) == failed and reasons()[-1] == "store_unavailable"
    monkeypatch.setattr(sso_state, "seen_logout_jti", real_seen)
    # The provider unreachable, then not asked again for a short while.
    monkeypatch.setattr(oc, "_DEFAULT_CACHE", oc.Cache())
    serving = oc.fetch_json
    fetched = []
    monkeypatch.setattr(oc, "fetch_json", lambda *a, **k: fetched.append(1) or (_ for _ in ()).throw(
        oc.OidcError(oc.TEMPORARILY_UNAVAILABLE, "down")))
    assert h.logout(p, token) == failed and reasons()[-1] == "temporarily_unavailable"
    monkeypatch.setattr(oc, "fetch_json", serving)
    assert h.logout(p, token) == failed and len(fetched) == 1
    monkeypatch.setattr(oc, "_DEFAULT_CACHE", oc.Cache())
    # Its address refused (a private one, not allowed for this provider).
    monkeypatch.setattr(oc, "_resolve", lambda host: ["10.0.0.7"])
    assert h.logout(p, token) == failed and reasons()[-1] == "endpoint_refused"
    monkeypatch.setattr(oc, "_resolve", lambda host: ["8.8.8.8"])
    monkeypatch.setattr(oc, "_DEFAULT_CACHE", oc.Cache())
    # Its discovery no longer fitting what the vault was configured with.
    h.discovery_overrides["issuer"] = "https://elsewhere.example.com"
    assert h.logout(p, token) == failed and reasons()[-1] == "issuer_mismatch"
    h.discovery_overrides.pop("issuer")
    monkeypatch.setattr(oc, "_DEFAULT_CACHE", oc.Cache())
    # Its keys not fetched.
    monkeypatch.setattr(oc, "fetch_json", lambda url, *a, **k: (_ for _ in ()).throw(oc.OidcError(oc.PROVIDER_ERROR, "not JSON"))
                        if url.endswith("/certs") else serving(url, *a, **k))
    assert h.logout(p, token) == failed and reasons()[-1] == "provider_error"
    monkeypatch.setattr(oc, "fetch_json", serving)
    monkeypatch.setattr(oc, "_DEFAULT_CACHE", oc.Cache())
    # A configuration the vault cannot read.
    real_config = sso.provider_config
    monkeypatch.setattr(sso, "provider_config", lambda row: (_ for _ in ()).throw(sso.Refusal("secret_unreadable", "secret")))
    assert h.logout(p, token) == failed and reasons()[-1] == "secret_unreadable"
    monkeypatch.setattr(sso, "provider_config", real_config)
    # Anything unexpected while verifying.
    real_verify = oc.verify_logout_token
    monkeypatch.setattr(oc, "verify_logout_token", lambda *a, **k: (_ for _ in ()).throw(ValueError("a key the library cannot read")))
    assert h.logout(p, token) == failed and reasons()[-1] == "verification_error"
    monkeypatch.setattr(oc, "verify_logout_token", real_verify)
    # Every slot busy past a short wait: recorded once per window.
    monkeypatch.setattr(sso_router, "_BACKCHANNEL_SLOTS", asyncio.Semaphore(0))
    monkeypatch.setattr(sso_router, "BACKCHANNEL_WAIT_SECONDS", 0.05)
    assert h.logout(p, token) == failed and reasons()[-1] == "busy"
    monkeypatch.setattr(sso_router, "_BACKCHANNEL_SLOTS", asyncio.Semaphore(sso_router.BACKCHANNEL_CONCURRENCY))
    assert 1 <= sso_router.BACKCHANNEL_CONCURRENCY <= 8 and sso_router.BACKCHANNEL_WAIT_SECONDS <= 10
    # A key the vault does not hold after a fresh fetch: the token's fault (invalid_request). Another unknown key
    # within the minute after that fetch may be newer than it: not the token's fault (logout_failed, and the token
    # is not spent).
    import time as _time
    def keyed(kid):
        now = int(_time.time())
        return h.signer.token({"iss": oc_issuer(), "aud": oc_client(), "iat": now, "exp": now + 120,
                               "jti": uuid.uuid4().hex, "sid": "s-1",
                               "events": {"http://schemas.openid.net/event/backchannel-logout": {}}}, kid=kid)
    assert h.logout(p, keyed("rotated-0")) == (400, {"error": "invalid_request"})        # the first fetch of the keys
    assert h.logout(p, keyed("rotated-1")) == (400, {"error": "invalid_request"})        # a refetch, still unknown
    assert h.logout(p, keyed("rotated-2")) == failed and reasons()[-1] == "temporarily_unavailable"
    monkeypatch.setattr(oc, "_DEFAULT_CACHE", oc.Cache())
    # A token whose own issuer is wrong: the token's fault.
    wrong = h.logout_token(sid="s-1", sub="subject-1", iss="https://elsewhere.example.com")
    assert h.logout(p, wrong) == (400, {"error": "invalid_request"}) and reasons()[-1] == "issuer_mismatch"
    # None of the failures spent the token: the provider's retry ends the session.
    assert all(s.is_active for s in h.active_sessions())
    status, body = h.logout(p, token)
    assert status == 200 and not [s for s in h.active_sessions() if s.is_active], body


def oc_issuer():
    return ISSUER


def oc_client():
    return CLIENT


def test_a_logout_that_waits_for_an_accounts_turn_holds_up_no_other_request(monkeypatch):
    """A provider's logout waits for the turn of each account it names, for as long as the connection waits for a
    lock, and is never answered as busy for it (a provider rarely sends a logout twice). It waits off the
    server's loop: a request that has nothing to do with it is answered meanwhile. On the loop, every request of
    every person waited with it."""
    import asyncio
    import threading
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    waiting, _ = _sign_in(h, p, sid="s-1")
    assert h.finish(waiting)[0] == 200 and len(h.active_sessions()) == 1
    token = h.logout_token(sid="s-1")
    at_the_turn, let_go, order = threading.Event(), threading.Event(), []
    turn = h.S._sessions_turn

    def held(db, user_id):
        order.append("the logout is at the turn")
        at_the_turn.set()
        let_go.wait(10)                               # held by somebody else for a while
        order.append("the turn is given")
        return turn(db, user_id)
    monkeypatch.setattr(h.S, "_sessions_turn", held)

    async def request(method, path, form=None):
        body = "&".join(f"{k}={v}" for k, v in (form or {}).items()).encode()
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
                 "query_string": b"", "headers": [(b"content-type", b"application/x-www-form-urlencoded")],
                 "client": ("203.0.113.9", 1234), "server": ("testserver", 80), "scheme": "https"}
        out = {}

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                out["status"] = message["status"]
        await h.S.app(scope, receive, send)
        return out["status"]

    async def both():
        logout = asyncio.ensure_future(request("POST", f"/auth/sso/{p.id}/backchannel-logout", {"logout_token": token}))
        while not at_the_turn.is_set():
            await asyncio.sleep(0.01)
            assert not logout.done(), logout.result()
        # The logout is waiting. Somebody else's request is answered now, not when the turn is given.
        other = await asyncio.wait_for(request("GET", "/auth/sso/reasons"), timeout=5)
        order.append("another request is answered")
        assert not logout.done()
        let_go.set()
        return other, await asyncio.wait_for(logout, timeout=10)
    from _async_run import run_coroutine
    other, logged_out = run_coroutine(both(), timeout=30)
    assert (other, logged_out) == (200, 200)
    assert order == ["the logout is at the turn", "another request is answered", "the turn is given"], order
    assert not [s for s in h.active_sessions() if s.is_active and not s.revoked]


def _counting_limiter(monkeypatch):
    """The limiter the middleware and the routes share, made to count for real: {(bucket, who): requests}."""
    from app.core import rate_limiter
    counts = {}

    def check(identifier, limit, window, prefix="rate_limit", fail_open=True):
        counts[(prefix, identifier)] = counts.get((prefix, identifier), 0) + 1
        return counts[(prefix, identifier)] <= limit, max(0, limit - counts[(prefix, identifier)]), 0
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", check)
    return counts


def test_a_providers_logouts_are_not_cut_off_by_the_sign_in_forms_limit(monkeypatch):
    """A provider sends its logouts from one address: more of them in a minute than a sign-in form allows are all
    taken. The general limit on /auth answered the later ones 429 before the route ran, and those sessions stayed
    (a provider is not asked to send again). And requests to other /auth routes from that address do not use the
    logouts' allowance up: the route counts its own, for each provider."""
    from app.core import rate_limiter
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    limit = int(h.S.settings.rate_limit_api_auth)
    many = limit + 3
    for n in range(many):
        waiting, _ = _sign_in(h, p, sid=f"s-{n}")
        assert h.finish(waiting)[0] == 200
    tokens = [h.logout_token(sid=f"s-{n}") for n in range(many)]
    counts = _counting_limiter(monkeypatch)
    # Somebody at the provider's address has used the sign-in form's allowance up first.
    for _ in range(limit + 1):
        last = _call(h.S, "POST", "/auth/login", {"username": "nobody", "password": "wrong"})[0]
    assert last == 429 and max(n for (bucket, _who), n in counts.items() if bucket == "rate_limit:api:auth") > limit
    assert [h.logout(p, token)[0] for token in tokens] == [200] * many
    assert not [s for s in h.active_sessions() if s.is_active and not s.revoked]
    # Counted by the route alone, for this provider and this address.
    logouts = {key: n for key, n in counts.items() if key[0] == "sso_backchannel"}
    assert list(logouts.values()) == [many] and str(p.id) in next(iter(logouts))[1]
    # What the middleware reads as such a logout, and what it does not.
    assert rate_limiter.is_provider_logout_request("POST", f"/auth/sso/{p.id}/backchannel-logout")
    assert rate_limiter.is_provider_logout_request("post", f"/auth/sso/{p.id}/backchannel-logout/")
    for method, path in (("GET", f"/auth/sso/{p.id}/backchannel-logout"), ("POST", "/auth/sso//backchannel-logout"),
                         ("POST", f"/auth/sso/{p.id}/backchannel-logout/more"), ("POST", f"/auth/sso/{p.id}/start"),
                         ("POST", f"/x/auth/sso/{p.id}/backchannel-logout"), ("POST", "/auth/login"), (None, None)):
        assert not rate_limiter.is_provider_logout_request(method, path), (method, path)
    # Every other /auth route is still counted in the class's bucket.
    assert rate_limiter.classify_api_rate_limit("POST", f"/auth/sso/{p.id}/start") == "auth"


def test_a_providers_logout_is_recorded_for_each_account_it_names(monkeypatch):
    """Activity showed "Provider signed the person out" for nobody: the row carried how many sessions ended and no
    account. It is written for each account the token named, with that account's count, also where the token
    named the person and none of their sessions was open; a token that named nobody here leaves one row, of
    nobody's."""
    from app.api import sso_router
    alice, bob, p = _user(), _user("bob"), _provider()
    h = Sessions(monkeypatch, [alice, bob], [p], identities=[_identity(alice, p), _identity(bob, p, subject="subject-bob")])
    for sid in ("s-1", "s-2"):
        waiting, _ = _sign_in(h, p, sid=sid)
        assert h.finish(waiting)[0] == 200
    written = []
    monkeypatch.setattr(sso_router, "_audit", lambda db, action, *, user=None, ip, details, status_="success", **kw: (
        written.append((action, getattr(user, "username", None), status_, dict(details)))))
    # By the person: both of Alice's sessions, in one row that is hers.
    assert h.logout(p, h.logout_token(sub="subject-1"))[0] == 200
    assert written == [("sso_backchannel_logout", "alice", "success", {"provider_id": str(p.id), "by": "sub", "sessions": 2})]
    # A person with no session open is named all the same: their sign-ins under way end with this.
    del written[:]
    assert h.logout(p, h.logout_token(sub="subject-bob"))[0] == 200
    assert written == [("sso_backchannel_logout", "bob", "success", {"provider_id": str(p.id), "by": "sub", "sessions": 0})]
    # A session nobody here has: one row, of nobody's.
    del written[:]
    assert h.logout(p, h.logout_token(sid="s-unknown"))[0] == 200
    assert written == [("sso_backchannel_logout", None, "success", {"provider_id": str(p.id), "by": "sid", "sessions": 0})]
    # By the provider's session: the one account it belongs to, and that session only.
    waiting, _ = _sign_in(h, p, sid="s-3")
    assert h.finish(waiting)[0] == 200
    other, _ = _sign_in(h, p, sid="s-4", sub="subject-bob", email="bob@example.test")
    assert h.finish(other)[0] == 200
    del written[:]
    assert h.logout(p, h.logout_token(sid="s-3"))[0] == 200
    assert written == [("sso_backchannel_logout", "alice", "success", {"provider_id": str(p.id), "by": "sid", "sessions": 1})]
    # Should one provider session ever stand on two accounts, each row says that account's own count.
    waiting, _ = _sign_in(h, p, sid="s-5")
    assert h.finish(waiting)[0] == 200
    for record in h.sso_sessions():
        if record.idp_sid == "s-4":
            record.idp_sid = "s-5"
    del written[:]
    assert h.logout(p, h.logout_token(sid="s-5"))[0] == 200
    assert sorted(written) == [
        ("sso_backchannel_logout", "alice", "success", {"provider_id": str(p.id), "by": "sid", "sessions": 1}),
        ("sso_backchannel_logout", "bob", "success", {"provider_id": str(p.id), "by": "sid", "sessions": 1})]


def test_a_logout_waits_for_a_slot_that_frees_up(monkeypatch):
    """Every slot in use, then one freed within the wait: the logout is verified, not refused."""
    import asyncio
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    _signed_in(h, p, sid="s-1")
    from app.api import sso_router
    released = []

    class FreedSoon:
        async def acquire(self):
            await asyncio.sleep(0.05)                # another logout gives its slot back meanwhile
            return True

        def release(self):
            released.append(True)
    monkeypatch.setattr(sso_router, "_BACKCHANNEL_SLOTS", FreedSoon())
    status, body = h.logout(p, h.logout_token(sid="s-1", sub="subject-1"))
    assert status == 200 and released == [True], body


def test_the_back_channel_logout_gives_its_connection_back_before_the_network_work(monkeypatch):
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    _signed_in(h, p, sid="s-1")
    from app.services import oidc_client as oc
    events = []
    real_rollback, real_discover = h.db.rollback, oc.discover
    monkeypatch.setattr(h.db, "rollback", lambda: events.append("rollback") or real_rollback())
    monkeypatch.setattr(oc, "discover", lambda *a, **k: events.append("discover") or real_discover(*a, **k))
    assert h.logout(p, h.logout_token(sid="s-1", sub="subject-1"))[0] == 200
    assert "rollback" in events and events.index("rollback") < events.index("discover"), events


def test_a_session_that_cannot_be_read_counts_as_live():
    """After a failed commit the token is forgotten when a named session is still live; a read that fails counts as
    live (the provider's retry then ends the sessions: the safer side)."""
    set_bare_api_env()
    from app.api import sso_router
    rolled = []

    class Broken:
        def query(self, *a, **k):
            raise RuntimeError("the connection is gone")

        def rollback(self):
            rolled.append(True)
    assert sso_router._a_session_is_live(Broken(), [uuid.uuid4()]) is True and rolled == [True]


def test_the_hint_cleanup_asks_whether_the_table_exists():
    """A database without the provider-session table (one a test builds with only the tables it needs, or a store
    the boot has not reached yet) gives nothing to clean and no error: the revocation that asked goes on."""
    set_bare_api_env()
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.services import sign_in
    engine = create_engine("sqlite://")
    db = sessionmaker(bind=engine)()
    try:
        assert sign_in.table_present(db, "sso_sessions") is False
        assert sign_in.forget_provider_logout_hints(db, [uuid.uuid4()]) == 0
        from app.core.models import SsoSession
        SsoSession.__table__.create(engine)
        assert sign_in.table_present(db, "sso_sessions") is True
        assert sign_in.forget_provider_logout_hints(db, [uuid.uuid4()]) == 0
    finally:
        db.close()


def test_an_ended_session_keeps_no_logout_hint(monkeypatch):
    """The encrypted ID token is kept for the provider's own logout at sign-out; a session the provider ended, an
    administrator revoked or that ran out makes none, so the token (with the person's claims) goes with it."""
    alice, p = _user(), _provider(policy={"sso_idp_logout": True})
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    for sid in ("s-1", "s-2", "s-3"):
        _signed_in(h, p, sid=sid)
    rows = {r.idp_sid: r for r in h.sso_sessions()}
    assert all(r.id_token_enc.startswith("enc:") for r in rows.values())
    assert h.logout(p, h.logout_token(sid="s-1", sub="subject-1"))[0] == 200
    assert rows["s-1"].id_token_enc is None and rows["s-2"].id_token_enc.startswith("enc:")
    h.S._revoke_sessions(h.db, user_id=alice.id, durable=True, except_session_token=None)
    assert rows["s-2"].id_token_enc is None and rows["s-3"].id_token_enc is None
    # (A session that simply runs out keeps its hint until the retention prune deletes the session's row, and the
    # record with it: the web app's idle clean-up marks sessions inactive, not revoked, and they may still work.)
    from app.services import auth_service as A
    # A session a password sign-in elsewhere marked inactive is not revoked and keeps working: it keeps its hint, so
    # its own sign-out still offers the provider's logout.
    _signed_in(h, p, sid="s-5")
    row5 = [r for r in h.sso_sessions() if r.idp_sid == "s-5"][0]
    session5 = [s for s in h.active_sessions() if s.id == row5.session_id][0]
    A.AuthService(h.db)._terminate_session(session5)
    assert session5.is_active is False and session5.revoked is False and row5.id_token_enc.startswith("enc:")
    # (A durable revocation's second pass revokes such a session and drops the hint: pinned on a real database in
    # tests/test_revoke_idle_sessions.py, since this store's queries are not generative.)


def test_a_second_step_after_the_provider_records_the_providers_session_whatever_route_finishes_it(monkeypatch):
    """A route that finishes the step after a provider's sign-in (the second factor, a passkey, an enrollment) may
    know nothing of providers: the pipeline carries the provider's session from the pending login, so the session's
    row names the provider's session id and subject (the back-channel logout finds it), its time and the hint."""
    alice, p = _user(), _provider(policy={"sso_idp_logout": True})
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    monkeypatch.setattr(h.S, "_login_second_factor_in_effect", lambda db, user: True)
    moment = int(time.time()) - 50
    location, _ = _sign_in(h, p, sid="idp-session-2fa", auth_time=moment)
    status, body = h.finish(location)
    assert status == 200 and body["stage"] == "second_factor", body
    from app.core.models import PendingLogin
    from app.services import sign_in as s
    claims = _claims(body["pre_auth_token"])
    (pending,) = [r for r in h.db.rows_of(PendingLogin) if str(r.id) == claims["pre_auth"]]
    s.read_pre_auth(claims, pending)
    assert h.sso_sessions() == []
    signed = s.finish(h.db, s.SignInResult(alice, s.methods_so_far(pending) + [s.TOTP], "203.0.113.9", pending=pending,
                                           provider_id=s.provider_of(pending)))
    assert isinstance(signed, s.SignedIn)
    (record,) = h.sso_sessions()
    assert record.idp_sid == "idp-session-2fa" and record.idp_sub == "subject-1" and record.id_token_enc.startswith("enc:eyJ")
    assert abs(record.auth_time.replace(tzinfo=None).timestamp() - datetime.utcfromtimestamp(moment).timestamp()) < 2
    # A field the route set itself is kept.
    result = s.SignInResult(alice, [s.TOTP], None, pending=pending, provider_id=s.provider_of(pending), provider_sid="route-sid")
    s.carry_provider_session(result)
    assert result.provider_sid == "route-sid" and result.provider_sub == "subject-1"


def test_a_logout_signed_with_a_key_too_short_to_trust_is_a_token_that_is_not_valid(monkeypatch):
    """The provider signs its logout tokens with an RSA key of 1024 bits. The key verifies nothing, so the token
    fails validation: 400 ``invalid_request``, however often it is sent. No session is ended on its word, and the
    record says it was the key, for the administrator who reads why the provider's logouts do nothing."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from app.services import oidc_client as oc
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    _signed_in(h, p, sid="s-1")
    monkeypatch.setattr(oc, "_DEFAULT_CACHE", oc.Cache())
    h.signer.rsa = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    token = h.logout_token(sid="s-1", sub="subject-1")
    for _ in range(2):
        assert h.logout(p, token) == (400, {"error": "invalid_request"})
    refused = [a for a in h.audits if a[0] == "sso_backchannel_logout"]
    assert [(a[1], a[2].get("reason")) for a in refused] == [("failure", "signing_key_too_short")] * 2
    assert all(s.is_active for s in h.active_sessions()) and h.revoked == []


def test_a_burst_of_logouts_behind_a_held_row_leaves_the_servers_threads_to_its_other_requests(monkeypatch):
    """A provider signs everybody out at once while a save holds its row. Each logout's database part waits for
    the row in a thread of the pool every request is answered from, holding a connection. The slot that bounds
    how many logouts are verified at once was given back before that part: 45 logouts took all 40 threads, and
    no other request of the vault (a sign-in, a file, a page) was answered until the burst had drained.

    The slot is kept to the end of the database's part: as many logouts as there are slots wait for the row, the
    rest wait for a slot on the loop and are answered as a failed logout, token not spent, when none comes."""
    import asyncio
    import json
    import threading
    from urllib.parse import urlencode
    from fastapi.responses import JSONResponse
    from starlette.concurrency import run_in_threadpool
    from _async_run import run_coroutine
    from app.api import sso_router
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    _signed_in(h, p, sid="s-1")
    row_let_go, lock = threading.Event(), threading.Lock()
    inside, most = [0], [0]

    def waits_for_the_row(db, row_id, scope, claims, client_ip):
        with lock:
            inside[0] += 1
            most[0] = max(most[0], inside[0])
        row_let_go.wait(60)                             # held until the test has looked (a minute at most)
        with lock:
            inside[0] -= 1
        return JSONResponse(status_code=200, content={})
    monkeypatch.setattr(sso_router, "_end_what_a_logout_names", waits_for_the_row)
    monkeypatch.setattr(sso_router, "BACKCHANNEL_WAIT_SECONDS", 0.4)
    slots = sso_router.BACKCHANNEL_CONCURRENCY
    burst = 45
    tokens = [h.logout_token(sid="s-1", sub="subject-1") for _ in range(burst)]

    async def post(token):
        payload = urlencode({"logout_token": token}).encode()
        path = f"/auth/sso/{p.id}/backchannel-logout"
        scope = {"type": "http", "http_version": "1.1", "method": "POST", "path": path, "raw_path": path.encode(),
                 "query_string": b"", "client": ("203.0.113.9", 1234), "server": ("testserver", 80), "scheme": "https",
                 "headers": [(b"content-type", b"application/x-www-form-urlencoded"),
                             (b"content-length", str(len(payload)).encode())]}
        got = {"body": b""}

        async def receive():
            return {"type": "http.request", "body": payload, "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                got["status"] = message["status"]
            elif message["type"] == "http.response.body":
                got["body"] += message.get("body", b"")
        await h.S.app(scope, receive, send)
        return got["status"], json.loads(got["body"] or b"null")

    async def meet():
        # The slots belong to this loop.
        monkeypatch.setattr(sso_router, "_BACKCHANNEL_SLOTS", asyncio.Semaphore(slots))
        sent = [asyncio.ensure_future(post(token)) for token in tokens]
        try:
            # Until every logout is at the row, or answered as failed for want of a slot, and for 1.2 s at least
            # (three slot waits, so a logout let past its slot would be at the row by then too). A loaded host only
            # makes the first part longer; a logout that waited for its slot past its wait would never be answered.
            loop = asyncio.get_running_loop()
            began = loop.time()
            while loop.time() - began < 1.2 or (
                    (inside[0] < slots or sum(1 for one in sent if one.done()) < burst - slots)
                    and loop.time() - began < 30):
                await asyncio.sleep(0.02)
            at_the_row = inside[0]
            # What any other request needs first: a thread of the pool. Asked while the row is still held (a minute
            # at most): a request that waited for the row's threads would wait that long.
            other = await asyncio.wait_for(run_in_threadpool(lambda: "answered"), timeout=20)
            answered_early = sum(1 for one in sent if one.done())
        finally:
            row_let_go.set()
        return at_the_row, other, answered_early, await asyncio.gather(*sent)

    at_the_row, other, answered_early, answers = run_coroutine(meet(), timeout=120)
    assert other == "answered"
    assert at_the_row == slots == most[0], (at_the_row, most[0])        # never more of them at the row than slots
    assert answered_early == burst - slots                              # the rest were answered while it was held
    assert sorted(a[0] for a in answers) == [200] * slots + [400] * (burst - slots)
    assert [a[1] for a in answers if a[0] == 400] == [{"error": "logout_failed"}] * (burst - slots)
    # Recorded as busy (at most once a window for a provider and a source, which the limiter's own test holds).
    refused = [a[2].get("reason") for a in h.audits if a[0] == "sso_backchannel_logout" and a[1] == "failure"]
    assert refused and set(refused) == {"busy"}, refused
    assert 1 <= slots <= 8


def test_a_logout_gives_its_slot_back_however_it_ends(monkeypatch):
    """Kept through the database's part, the slot is still given back: after a logout that ended sessions, one
    refused as not valid, one the vault could not act on, and one whose database part raised."""
    import asyncio
    from app.api import sso_router
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    _signed_in(h, p, sid="s-1")
    slots = sso_router.BACKCHANNEL_CONCURRENCY

    class Counted(asyncio.Semaphore):
        taken = given = 0

        async def acquire(self):
            type(self).taken += 1
            return await super().acquire()

        def release(self):
            type(self).given += 1
            return super().release()

    def logout(token):
        """The route itself, on a loop of its own with slots of its own."""
        from _async_run import run_coroutine

        class Request:
            headers = {}
            client = types.SimpleNamespace(host="203.0.113.9")

            async def form(self):
                return {"logout_token": token}

        async def run():
            monkeypatch.setattr(sso_router, "_BACKCHANNEL_SLOTS", Counted(slots))
            return (await sso_router.backchannel_logout(str(p.id), Request(), h.db)).status_code
        return run_coroutine(run(), timeout=30)

    assert logout(h.logout_token(sid="s-1", sub="subject-1")) == 200
    assert (Counted.taken, Counted.given) == (1, 1)
    assert logout("not-a-token") == 400
    assert (Counted.taken, Counted.given) == (2, 2)

    def raises(*a, **k):
        raise RuntimeError("the database went away")
    monkeypatch.setattr(sso_router, "_end_what_a_logout_names", raises)
    with pytest.raises(RuntimeError, match="the database went away"):
        logout(h.logout_token(sid="s-1", sub="subject-1"))
    assert (Counted.taken, Counted.given) == (3, 3)


def test_a_logout_that_could_not_be_applied_does_not_spend_the_token(monkeypatch):
    """The token's id is recorded when it is verified; if the sessions could not be ended, the id is forgotten and
    the answer is the failed logout, so the same token sent again ends them."""
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    _signed_in(h, p, sid="s-1")
    token = h.logout_token(sid="s-1", sub="subject-1")
    through = h.S._revoke_sessions
    calls = []

    def failing_once(db, **kw):
        calls.append(kw)
        if len(calls) == 1:
            raise RuntimeError("the database went away")
        return through(db, **kw)
    monkeypatch.setattr(h.S, "_revoke_sessions", failing_once)
    status, body = h.logout(p, token)
    assert (status, body) == (400, {"error": "logout_failed"})
    assert all(s.is_active for s in h.active_sessions())
    assert any(a[0] == "sso_backchannel_logout" and a[1] == "failure" and a[2].get("reason") == "revocation_failed"
               for a in h.audits), h.audits
    status, body = h.logout(p, token)
    assert status == 200 and not [s for s in h.active_sessions() if s.is_active], body


def test_a_logout_reads_the_sessions_again_under_the_turn_of_the_accounts_it_names(monkeypatch):
    """A renewal ("Stay signed in") moves the provider's session to a new session row under the account's turn at
    its sessions. The logout finds whose sessions the token names, takes those accounts' turn, and reads the
    sessions again under it: a renewal that committed while the logout waited for the turn is seen whole, and the
    session it made is ended with the rest."""
    from app.core.models import ActiveSession, SsoSession
    alice, bob, p = _user(), _user("bob"), _provider()
    h = Sessions(monkeypatch, [alice, bob], [p], identities=[_identity(alice, p), _identity(bob, p, subject="subject-bob")])
    _signed_in(h, p, sid="s-1")
    _signed_in(h, p, sid="s-bob", sub="subject-bob", email="bob@example.test")
    old = [s for s in h.active_sessions() if s.user_id == alice.id][0]
    kept = [r for r in h.sso_sessions() if r.session_id == old.id][0]
    order, made = [], []

    def turn(db, user_id):
        order.append(("turn", str(user_id)))
        if not made:
            # The renewal the logout waited for: the old session ended, a new one in its place with the record.
            new = ActiveSession(session_token=uuid.uuid4().hex, user_id=alice.id, ip_address="127.0.0.1")
            h.db.add(new)
            h.db.add(SsoSession(session_id=new.id, provider_id=kept.provider_id, idp_sid=kept.idp_sid,
                                idp_sub=kept.idp_sub, auth_time=kept.auth_time, id_token_enc="enc:hint"))
            old.is_active, old.revoked, kept.id_token_enc = False, True, None
            made.append(new)
    monkeypatch.setattr(h.S, "_sessions_turn", turn)
    through = h.S._revoke_sessions

    def revoke(db, **kw):
        order.append(("revoke", sorted(str(i) for i in kw["session_ids"])))
        return through(db, **kw)
    monkeypatch.setattr(h.S, "_revoke_sessions", revoke)
    status, body = h.logout(p, h.logout_token(sid="s-1", sub="subject-1"))
    assert (status, body) == (200, {})
    # The turn of the account the token names (alice's, nobody else's), before anything is ended; then one
    # revocation of what the second read found: the old session's record and the new one's.
    assert order == [("turn", str(alice.id)), ("revoke", sorted([str(old.id), str(made[0].id)]))]
    assert made[0].is_active is False and made[0].revoked is True
    assert [s for s in h.active_sessions() if s.is_active and s.user_id == bob.id]
    assert any(a[0] == "sso_backchannel_logout" and a[1] == "success" and a[2]["sessions"] == 1 for a in h.audits), h.audits


def test_an_unlink_reads_the_sessions_again_under_the_turn_of_the_accounts_that_own_them(monkeypatch):
    """The same for an unlink. It ends the sessions that came through the identity: it finds them, takes the turn
    of the accounts they belong to, and reads them again under it. A renewal of one of them that committed while
    the unlink waited for the turn moved the provider's record to a new session; ended by the ids read first, that
    new session would go on working until its token ran out, signed in through an identity that is gone."""
    from app.api import sso_router
    from app.core.models import ActiveSession, SsoSession
    alice, bob, p = _user(), _user("bob"), _provider()
    identity = _identity(alice, p)
    h = Sessions(monkeypatch, [alice, bob], [p], identities=[identity, _identity(bob, p, subject="subject-bob")])
    _signed_in(h, p, sid="s-1")
    _signed_in(h, p, sid="s-bob", sub="subject-bob", email="bob@example.test")
    old = [s for s in h.active_sessions() if s.user_id == alice.id][0]
    kept = [r for r in h.sso_sessions() if r.session_id == old.id][0]
    order, made = [], []

    def turn(db, user_id):
        order.append(("turn", str(user_id)))
        if not made:
            new = ActiveSession(session_token=uuid.uuid4().hex, user_id=alice.id, ip_address="127.0.0.1")
            h.db.add(new)
            h.db.add(SsoSession(session_id=new.id, provider_id=kept.provider_id, idp_sid=kept.idp_sid,
                                idp_sub=kept.idp_sub, auth_time=kept.auth_time, id_token_enc="enc:hint"))
            old.is_active, old.revoked = False, True
            h.sso_sessions().remove(kept)                       # the record moved with the renewal
            made.append(new)
    monkeypatch.setattr(h.S, "_sessions_turn", turn)
    through = h.S._revoke_sessions

    def revoke(db, **kw):
        order.append(("revoke", sorted(str(i) for i in kw["session_ids"])))
        return through(db, **kw)
    monkeypatch.setattr(h.S, "_revoke_sessions", revoke)
    sso_router._end_what_came_through(h.db, alice, identity)
    # Alice's turn, then what the second read found: the session the renewal made, not the id read before it.
    assert order == [("turn", str(alice.id)), ("revoke", [str(made[0].id)])]
    assert made[0].is_active is False and made[0].revoked is True
    assert [s for s in h.active_sessions() if s.is_active and s.user_id == bob.id]      # bob's is another identity's


def test_a_logout_that_names_several_accounts_takes_their_turns_in_one_order(monkeypatch):
    """By subject, a token can name sessions of one account only; by a session id shared across accounts it cannot
    either. The order is fixed all the same, so two logouts never wait on each other's turn."""
    from app.api import sso_router
    from app.core.models import ActiveSession
    alice, bob, p = _user(), _user("bob"), _provider()
    h = Sessions(monkeypatch, [alice, bob], [p], identities=[_identity(alice, p), _identity(bob, p, subject="subject-bob")])
    _signed_in(h, p, sid="s-1")
    _signed_in(h, p, sid="s-bob", sub="subject-bob", email="bob@example.test")
    ids = [s.id for s in h.active_sessions()]
    assert sso_router._owners_of(h.db, ids) == sorted([str(alice.id), str(bob.id)])
    assert sso_router._owners_of(h.db, list(reversed(ids))) == sorted([str(alice.id), str(bob.id)])
    assert sso_router._owners_of(h.db, []) == [] and sso_router._owners_of(h.db, [uuid.uuid4()]) == []
    # Many owners, their sessions found in no order: by the account's id all the same.
    many = sorted(uuid.uuid4() for _ in range(12))
    rows = [types.SimpleNamespace(id=uuid.uuid4(), user_id=owner, is_active=True, revoked=False)
            for owner in reversed(many)]
    rows[0], rows[5] = rows[5], rows[0]
    h.db.rows_of(ActiveSession).extend(rows)
    assert sso_router._owners_of(h.db, [r.id for r in rows]) == sorted(str(owner) for owner in many)
    del h.db.rows_of(ActiveSession)[-len(rows):]
    # A token that names no session and nobody the vault knows takes no turn and ends nothing. One that names a
    # person takes that account's turn, with or without a session of theirs: a sign-in of theirs being written is
    # waited for, and the sessions are read after it.
    turns = []
    monkeypatch.setattr(h.S, "_sessions_turn", lambda db, user_id: turns.append(str(user_id)))
    status, _ = h.logout(p, h.logout_token(sid="no-such-session", sub="nobody-here"))
    assert status == 200 and turns == [] and h.revoked == []
    status, _ = h.logout(p, h.logout_token(sid="no-such-session"))
    assert status == 200 and turns == [] and h.revoked == []
    status, _ = h.logout(p, h.logout_token(sid="no-such-session", sub="subject-1"))
    assert status == 200 and turns == [str(alice.id)] and h.revoked == []
    assert all(s.is_active for s in h.db.rows_of(ActiveSession))
    # Sessions of one account and the person named being another: both turns, in the one order.
    del turns[:]
    status, _ = h.logout(p, h.logout_token(sid="s-bob", sub="subject-1"))
    assert status == 200 and turns == sorted([str(alice.id), str(bob.id)]), turns


def test_a_logout_by_session_id_ends_the_sign_in_under_way_that_came_through_that_session(monkeypatch):
    """A sign-in waiting in its handover code, or held for a further step, carries the provider's session id and
    would record it on a new vault session that no later logout names. The logout remembers when it logged the
    session out; a sign-in the provider answered before that is refused where it is written, and the refusal is
    recorded for what it is. A sign-in the provider answers after its logout is a new one, though it carries the
    same session id (a provider may keep one): it is finished as ever."""
    from app.core import sso_state
    from app.services import sign_in
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    order = []
    lock = h.db.query

    def query(*entities):
        made = lock(*entities)
        through = made.with_for_update

        def with_for_update(**kw):
            order.append(("row", getattr(entities[0], "__tablename__", None), kw))
            return through(**kw)
        made.with_for_update = with_for_update
        return made
    monkeypatch.setattr(h.db, "query", query)
    noted = sso_state.note_logged_out
    monkeypatch.setattr(sso_state, "note_logged_out",
                        lambda **kw: (order.append(("note", kw.get("sid"), kw.get("sub"), kw["scope"])), noted(**kw))[1])
    waiting, _ = _sign_in(h, p, sid="s-held")
    other, _ = _sign_in(h, p, sid="s-other")
    del order[:]
    assert h.logout(p, h.logout_token(sid="s-held", sub="subject-1"))[0] == 200
    # The provider's row for the logout before anything else, the key left free; then the session noted, and
    # not the person: the token names one session of theirs.
    assert order[:2] == [("row", "sso_providers", {"key_share": True}), ("note", "s-held", None, str(p.id))], order
    status, body = h.finish(waiting)
    assert status == 401 and body == {"detail": "This sign-in cannot be completed; start again."}, body
    assert not h.active_sessions()
    assert ("login_failure", alice.username, sign_in.PROVIDER_LOGGED_OUT_REASON) in h.audits, h.audits
    # Another session of the provider's is another sign-in: finished as ever.
    assert h.finish(other)[0] == 200 and len(h.active_sessions()) == 1
    # The person signs in again, and the provider answers with the session id it had: a new sign-in.
    again, _ = _sign_in(h, p, sid="s-held")
    assert h.finish(again)[0] == 200 and len(h.active_sessions()) == 2
    # The same session id at another provider is not this provider's.
    assert sso_state.logged_out_since(scope=str(p.id), sid="s-held") is not None
    assert sso_state.logged_out_since(scope=str(uuid.uuid4()), sid="s-held") is None
    assert sso_state.logged_out_since(scope=str(p.id), sid="", sub=None) is None
    assert sso_state.logged_out_since(scope=str(p.id), sub="s-held") is None           # a session id is no subject
    # Kept for longer than a sign-in lasts from its start: the state's ten minutes, the handover code's one and a
    # held step's five.
    assert h.redis.ttl[sso_state._logged_out_key("sid", "s-held", str(p.id))] == sso_state.LOGGED_OUT_TTL_SECONDS
    assert sso_state.LOGGED_OUT_TTL_SECONDS > (sso_state.STATE_TTL_SECONDS + sso_state.HANDOVER_TTL_SECONDS
                                               + sign_in.PRE_AUTH_TTL_MINUTES * 60)


def test_a_logout_taken_while_the_provider_is_asked_for_its_answer_ends_that_sign_in(monkeypatch):
    """The vault exchanges the code and resolves the account, and that takes its time. A logout taken meanwhile
    finds no session of the sign-in to end. The sign-in counts from when the vault began it, so it is refused
    where it is written; counted from when the answer was taken, it finished with the session the provider had
    just logged out, and no later logout named it."""
    from app.services import sso_sign_in as sso
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    answered = sso.verified_answer

    def logged_out_while_the_provider_answers(*args, **kwargs):
        answer = answered(*args, **kwargs)
        assert h.logout(p, h.logout_token(sid="s-held", sub=...))[0] == 200
        return answer
    monkeypatch.setattr(sso, "verified_answer", logged_out_while_the_provider_answers)
    waiting, _ = _sign_in(h, p, sid="s-held")
    assert waiting.startswith("/#sso="), waiting
    status, body = h.finish(waiting)
    assert status == 401 and body == {"detail": "This sign-in cannot be completed; start again."}, body
    assert not h.active_sessions()
    # The same logout, and a sign-in begun after it: a new one, finished as ever.
    monkeypatch.setattr(sso, "verified_answer", answered)
    again, _ = _sign_in(h, p, sid="s-held")
    assert h.finish(again)[0] == 200 and len(h.active_sessions()) == 1


def test_a_redirect_held_across_a_logout_is_not_finished_into_a_session(monkeypatch):
    """A browser holds the provider's redirect, whose code was issued while the provider's session was live, and
    sends it after the provider logged that session out. The sign-in counts from its start at the vault, which
    is before the logout: refused."""
    from app.core import sso_state
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    status, out = h.start(p)
    assert status == 200, out
    state, record = h.state_of(out["authorization_url"])
    assert isinstance(record["asked_at"], float) and int(record["asked_at"]) == record["started_at"]
    assert h.logout(p, h.logout_token(sid="s-held", sub=...))[0] == 200
    since = sso_state.logged_out_since(scope=str(p.id), sid="s-held")
    assert since is not None and record["asked_at"] <= since
    h.claims_override = {"sid": "s-held"}
    status, location, _ = h.callback(p, state)
    assert status == 302 and location.startswith("/#sso="), location
    status, body = h.finish(location)
    assert status == 401 and body == {"detail": "This sign-in cannot be completed; start again."}, body
    assert not h.active_sessions()


def test_a_sign_in_counts_from_when_the_vault_began_it(monkeypatch):
    from app.core import sso_state
    from app.services import sso_sign_in as sso
    # The state's own moment, exact; a state without it gives its whole second, which is not later.
    assert sso_state.began_at(types.SimpleNamespace(asked_at=1000.75, started_at=1000)) == 1000.75
    assert sso_state.began_at(types.SimpleNamespace(asked_at=None, started_at=1000)) == 1000.0
    assert sso_state.began_at(types.SimpleNamespace(asked_at=True, started_at=1000)) == 1000.0
    assert sso_state.began_at(types.SimpleNamespace(started_at=1000)) == 1000.0
    # A state whose moment is not a number is no state.
    whole = {"state": "s", "provider_id": "p", "purpose": sso_state.SIGN_IN, "nonce": "n", "code_verifier": "v",
             "verifier_hash": "h"}
    assert sso_state.LoginState.from_payload({**whole, "asked_at": 12.5}).asked_at == 12.5
    assert sso_state.LoginState.from_payload(whole).asked_at is None
    for odd in ("12.5", True, [1]):
        assert sso_state.LoginState.from_payload({**whole, "asked_at": odd}) is None, odd
    # The result carries the moment it is given. A caller that cannot say when the sign-in was begun is refused
    # as an unknown sign-in: taken as now, a missing moment let a sign-in finish that a logout had ended.
    alice, p = _user(), _provider()
    answer = types.SimpleNamespace(auth_time=None, sid="s-1", subject="subject-1", id_token="t", amr=[], acr=None)
    monkeypatch.setattr(sso, "linked_on_the_providers_word", lambda db, user, identity: False)
    monkeypatch.setattr(sso, "mfa_trusted", lambda row, answer: False)
    given = sso.pipeline_result(None, p, alice, answer, provider_id=str(p.id), client_ip=None, began_at=1000.75)
    assert given.provider_answered_at == 1000.75
    for nothing in (None, True, "1000"):
        with pytest.raises(sso.Refusal) as refused:
            sso.pipeline_result(None, p, alice, answer, provider_id=str(p.id), client_ip=None, began_at=nothing)
        assert refused.value.code == sso.STATE_UNKNOWN, nothing
    with pytest.raises(TypeError):                           # and it cannot be left out
        sso.pipeline_result(None, p, alice, answer, provider_id=str(p.id), client_ip=None)
    assert sso.pipeline_result(None, p, alice, answer, provider_id=str(p.id), client_ip=None,
                               began_at=0).provider_answered_at == 0.0


def test_a_logout_by_the_subject_ends_the_persons_sign_ins_under_way_through_the_provider_and_no_others(monkeypatch):
    """A token that names the person and no session ends every session of theirs at this provider, and no
    session id says which sign-ins under way came through one. The person is remembered as logged out at that
    moment: a sign-in of theirs the provider answered before it (waiting in its handover code, say) is refused,
    one it answers after is finished, and another person's is never touched."""
    alice, bob, p = _user(), _user("bob"), _provider()
    h = Sessions(monkeypatch, [alice, bob], [p], identities=[_identity(alice, p), _identity(bob, p, subject="subject-bob")])
    waiting, _ = _sign_in(h, p, sid="s-1")
    bobs, _ = _sign_in(h, p, sid="s-bob", sub="subject-bob", email="bob@example.test")
    turns = []
    turn = h.S._sessions_turn
    monkeypatch.setattr(h.S, "_sessions_turn", lambda db, user_id: (turns.append(str(user_id)), turn(db, user_id))[1])
    assert h.logout(p, h.logout_token(sub="subject-1"))[0] == 200
    assert str(alice.id) in turns and str(bob.id) not in turns
    del turns[:]
    status, body = h.finish(waiting)
    assert status == 401 and body == {"detail": "This sign-in cannot be completed; start again."}, body
    assert h.finish(bobs)[0] == 200
    assert [s.user_id for s in h.active_sessions()] == [bob.id]
    again, _ = _sign_in(h, p, sid="s-2")
    assert h.finish(again)[0] == 200 and len(h.active_sessions()) == 2


def test_a_held_sign_in_carries_when_the_provider_answered_and_one_that_does_not_say_is_taken_as_before(monkeypatch):
    """The moment the vault began the sign-in rides with it: in the handover record, and in the token of a step
    that holds it. A sign-in that carries none is taken as begun before any logout. (The name of this test and of
    the field keep an older wording: the moment is the sign-in's start, not the provider's answer.)"""
    import types as _types
    from app.core import sso_state
    from app.services import sign_in
    row = _types.SimpleNamespace(id=uuid.uuid4(), policy=None)
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])

    def carried(**fields):
        return _types.SimpleNamespace(pending=None, provider_sid=None, provider_sub=None, provider_answered_at=None,
                                      **fields)
    sso_state.note_logged_out(scope=str(row.id), sid="s-1", at=1000.0)
    assert sign_in.logged_out_at_the_provider(row, carried()) is False                       # names nothing
    for answered, refused in ((999.0, True), (1000.0, True), (1000.5, False), (None, True), ("1001", True), (True, True)):
        result = carried()
        result.provider_sid, result.provider_answered_at = "s-1", answered
        assert sign_in.logged_out_at_the_provider(row, result) is refused, answered
    # From the token of a held step, where the result itself says nothing.
    held = _types.SimpleNamespace(_provider_sid="s-1", _provider_sub=None, _provider_answered_at=1000.5)
    result = carried()
    result.pending = held
    assert sign_in.logged_out_at_the_provider(row, result) is False
    held._provider_answered_at = 999.0
    assert sign_in.logged_out_at_the_provider(row, result) is True
    # A later logout of the person counts beside an earlier one of the session: the later moment decides.
    sso_state.note_logged_out(scope=str(row.id), sub="subject-9", at=2000.0)
    result = carried()
    result.provider_sid, result.provider_sub, result.provider_answered_at = "s-1", "subject-9", 1500.0
    assert sign_in.logged_out_at_the_provider(row, result) is True
    result.provider_answered_at = 2000.5
    assert sign_in.logged_out_at_the_provider(row, result) is False
    # A note that cannot be read counts as a logout made now.
    h.redis.rows[sso_state._logged_out_key("sid", "s-odd", str(row.id))] = "not a moment"
    assert sso_state.logged_out_since(scope=str(row.id), sid="s-odd") >= time.time() - 5
    # The moment rides in the handover record and in the pre-authentication token.
    waiting, _ = _sign_in(h, p, sid="s-7")
    records = [v for k, v in h.redis.rows.items() if k.startswith("signin:code:")]
    import json
    assert records and abs(json.loads(records[-1])["provider_answered_at"] - time.time()) < 60
    payload = {"stage": "second_factor", "methods_so_far": [], "idp": str(p.id), "idp_sid": "s-7", "idp_at": 1234.5}
    pending = _types.SimpleNamespace()
    sign_in.read_pre_auth(payload, pending)
    assert pending._provider_answered_at == 1234.5
    assert sign_in.provider_session_of(pending)["provider_answered_at"] == 1234.5
    for odd in ("1234", True, None):
        sign_in.read_pre_auth(dict(payload, idp_at=odd), pending)
        assert pending._provider_answered_at is None, odd


def test_a_logged_out_session_is_asked_about_only_where_the_providers_logouts_are_taken(monkeypatch):
    """With the provider's logout option off nothing is noted and nothing asked; with it on, a store that cannot
    be reached refuses the sign-in as busy (whether the person was logged out cannot be told), and writes none."""
    from app.core import sso_state
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    waiting, _ = _sign_in(h, p, sid="s-1")
    again, _ = _sign_in(h, p, sid="s-2")

    def down(**kw):
        raise sso_state.Unavailable("down")
    monkeypatch.setattr(sso_state, "logged_out_since", down)
    status, body = h.finish(waiting)
    assert status == 503 and "busy" in body["detail"], body
    assert not h.active_sessions()
    # The refusal says when to come back, as every busy answer does.
    import types as _types
    from fastapi import HTTPException
    from app.services import sign_in
    asked = _types.SimpleNamespace(pending=None, provider_sid="s-1", provider_sub=None, provider_answered_at=1.0)
    with pytest.raises(HTTPException) as busy:
        sign_in.logged_out_at_the_provider(p, asked)
    assert (busy.value.status_code, busy.value.detail) == (503, sign_in.PROVIDER_BUSY)
    assert busy.value.headers == {"Retry-After": "5"}
    p.policy = {"sso_backchannel_logout": False}
    assert h.finish(again)[0] == 200 and len(h.active_sessions()) == 1


def test_a_logout_that_cannot_note_what_it_names_fails_and_ends_nothing(monkeypatch):
    """The store down where the logout is noted: the logout failed, nothing is ended, and the token is not
    spent, so the same token sent again is honoured."""
    from app.core import sso_state
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    _signed_in(h, p, sid="s-1")
    token = h.logout_token(sid="s-1", sub="subject-1")
    real = sso_state.note_logged_out

    def down(**kw):
        raise sso_state.Unavailable("down")
    monkeypatch.setattr(sso_state, "note_logged_out", down)
    status, body = h.logout(p, token)
    assert status == 400 and body == {"error": "logout_failed"}, body
    assert all(s.is_active for s in h.active_sessions()) and h.revoked == []
    monkeypatch.setattr(sso_state, "note_logged_out", real)
    assert h.logout(p, token)[0] == 200 and not [s for s in h.active_sessions() if s.is_active]


def test_a_sign_in_through_a_provider_holds_the_providers_row_before_the_accounts_turn(monkeypatch):
    """Where a session or a held sign-in is written: the provider's row first, shared (what turns the provider off,
    saves it or removes it takes the row for itself and waits, or is waited for), then the account's turn, then the
    account and the provider judged again as they are committed. A sign-in through no provider takes no row."""
    from app.core.models import SsoProvider
    from app.services import sign_in
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    order = []
    through = h.db.query

    def query(*entities):
        made = through(*entities)
        lock = made.with_for_update

        def with_for_update(**kw):
            order.append(("row", getattr(entities[0], "__tablename__", None), kw))
            return lock(**kw)
        made.with_for_update = with_for_update
        return made
    monkeypatch.setattr(h.db, "query", query)
    turn = h.S._sessions_turn
    monkeypatch.setattr(h.S, "_sessions_turn", lambda db, user_id: (order.append(("turn", str(user_id))), turn(db, user_id))[1])
    stands = sign_in.refuse_unless_the_provider_stands
    monkeypatch.setattr(sign_in, "refuse_unless_the_provider_stands",
                        lambda db, result: (order.append(("provider judged",)), stands(db, result))[1])
    waiting, _ = _sign_in(h, p, sid="s-1")
    del order[:]
    assert h.finish(waiting)[0] == 200
    rows = [i for i, step in enumerate(order) if step[:2] == ("row", SsoProvider.__tablename__)]
    turns = [i for i, step in enumerate(order) if step[0] == "turn"]
    judged = [i for i, step in enumerate(order) if step == ("provider judged",)]
    assert rows and turns and rows[0] < turns[0], order
    assert order[rows[0]][2] == {"read": True}, order           # shared: sign-ins do not wait for each other
    assert judged and judged[-1] > turns[0], order               # judged again in the turn, after any wait
    # Turned off while the sign-in waited for its turn: refused in the turn, and nothing is written.
    another, _ = _sign_in(h, p, sid="s-2")
    before = len(h.active_sessions())

    def turned_off_meanwhile(db, user_id):
        p.state = "disabled"
    monkeypatch.setattr(h.S, "_sessions_turn", turned_off_meanwhile)
    status, body = h.finish(another)
    assert status == 401 and body == {"detail": "This sign-in cannot be completed; start again."}, body
    assert len(h.active_sessions()) == before


def test_a_sign_in_waits_a_short_time_for_its_providers_row(monkeypatch):
    """The routes that finish a sign-in are answered on the server's one loop: the wait for the provider's row is
    the short one of where a sign-in is written, not the connection's own."""
    from app.core.models import SsoProvider
    from app.services import sign_in
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    order = []
    through = h.db.query

    def query(*entities):
        made = through(*entities)
        lock = made.with_for_update

        def with_for_update(**kw):
            order.append(("row", getattr(entities[0], "__tablename__", None)))
            return lock(**kw)
        made.with_for_update = with_for_update
        return made
    monkeypatch.setattr(h.db, "query", query)

    def short(db, take):
        order.append("a short wait begins")
        taken = take()
        order.append("a short wait ends")
        return taken
    monkeypatch.setattr(sign_in, "with_a_short_wait", short)
    result = sign_in.SignInResult(alice, [], "192.0.2.1", provider_id=str(p.id))
    sign_in.hold_the_providers_row(h.db, result)
    assert order == ["a short wait begins", ("row", SsoProvider.__tablename__), "a short wait ends"], order


def test_the_providers_row_is_not_asked_for_by_a_sign_in_that_came_through_none():
    import types as _types
    from app.services import sign_in
    asked = []
    db = _types.SimpleNamespace(query=lambda *a: asked.append(a))
    sign_in.hold_the_providers_row(db, _types.SimpleNamespace(is_temporary=False, provider_id=None))
    sign_in.hold_the_providers_row(db, _types.SimpleNamespace(is_temporary=True, provider_id=str(uuid.uuid4())))
    sign_in.hold_the_providers_row(db, _types.SimpleNamespace(is_temporary=False, provider_id="not-an-id"))
    assert asked == []


def test_a_providers_row_held_too_long_refuses_the_sign_in_as_busy_and_writes_nothing(monkeypatch):
    import types as _types
    from fastapi import HTTPException
    from sqlalchemy.exc import OperationalError
    from app.services import sign_in

    class Held(Exception):
        pgcode = "55P03"

    class Other(Exception):
        pgcode = "40001"
    rolled = []

    def raising(orig):
        def query(*a):
            raise OperationalError("select", {}, orig)
        return _types.SimpleNamespace(query=query, rollback=lambda: rolled.append(1))
    dropped = []
    monkeypatch.setattr(sign_in, "delete_session_by_token", lambda db, token: dropped.append(token))
    result = _types.SimpleNamespace(is_temporary=False, provider_id=str(uuid.uuid4()), session_token="the-doors")
    with pytest.raises(HTTPException) as busy:
        sign_in.hold_the_providers_row(raising(Held()), result)
    assert busy.value.status_code == 503 and "busy" in busy.value.detail and rolled == [1]
    # A time to come back, and the session the password door made for this sign-in is deleted with it.
    from app.core import sign_in_lockout
    assert busy.value.headers == {"Retry-After": str(sign_in_lockout.BUSY_RETRY_SECONDS)}
    assert dropped == ["the-doors"] and result.session_token is None
    result.session_token = None
    with pytest.raises(OperationalError):
        sign_in.hold_the_providers_row(raising(Other()), result)


def test_what_ends_a_providers_sessions_spends_the_sign_ins_under_way_through_one_helper():
    """An unlink and a provider's refusal end the sessions that came through the identity, and the account's
    sign-ins under way with them: through the helper every other such place uses, which also drops a set-up left
    half-way. Counted, so a place added later is seen."""
    import inspect
    from app.api import sso_router
    from app.services import sso_freshness
    spends = "sign_in.spend_sign_ins_under_way("
    assert inspect.getsource(sso_router).count(spends) == 1          # the unlink's ending
    assert spends in inspect.getsource(sso_router._end_what_came_through)
    # A provider's logout spends none: it remembers what it names, and a sign-in the provider answered before
    # is refused where it is written (the tests of the logout above).
    assert spends not in inspect.getsource(sso_router.backchannel_logout)
    assert inspect.getsource(sso_freshness).count(spends) == 1
    for module in (sso_router, sso_freshness):
        assert "PendingLogin.consumed_at:" not in inspect.getsource(module), module.__name__


def test_a_store_emptied_between_a_logout_and_the_held_step_does_not_let_the_sign_in_finish(monkeypatch):
    """The provider logs a session out while the sign-in that came through it waits at the vault. The logout is
    kept as a note in the store, which holds it in memory only. The store is emptied (an update or a restart of
    the host makes its container anew): the note is gone, and the provider does not send its logout again.
    Finished then, the sign-in made a session for the provider's session that was logged out, to live until its
    time ran out. The memory says from when it is whole, and a sign-in begun before that is refused: the person
    starts again. The control: with the store as it was, the note itself refuses; and a sign-in begun after the
    store came back is finished as ever."""
    from app.core import sso_state
    from app.services import sign_in
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    waiting, _ = _sign_in(h, p, sid="s-held")
    control, _ = _sign_in(h, p, sid="s-control")
    assert h.logout(p, h.logout_token(sid="s-held", sub="subject-1"))[0] == 200
    assert h.logout(p, h.logout_token(sid="s-control", sub="subject-1"))[0] == 200
    # The control: the note is there, and refuses.
    status, body = h.finish(control)
    assert status == 401 and ("login_failure", alice.username, sign_in.PROVIDER_LOGGED_OUT_REASON) in h.audits
    # The store is emptied: the note, the mark and every state go; the code the person holds is still theirs to
    # redeem (kept for the test: it is what a store that kept only that much would hold).
    kept = {key: value for key, value in h.redis.rows.items() if key.startswith("signin:code:")}
    h.redis.rows.clear()
    h.redis.rows.update(kept)
    assert sso_state.logged_out_since(scope=str(p.id), sid="s-held") is None                 # the logout is forgotten
    status, body = h.finish(waiting)
    assert status == 401 and body == {"detail": "This sign-in cannot be completed; start again."}, body
    assert not h.active_sessions()
    assert ("login_failure", alice.username, sign_in.LOGOUT_MEMORY_REASON) in h.audits, h.audits
    # A sign-in begun now, after the store came back, is covered from its start and finishes; and so does one
    # that is still under way when another person begins theirs.
    again, _ = _sign_in(h, p, sid="s-held")
    time.sleep(0.02)
    later, _ = _sign_in(h, p, sid="s-later")
    assert h.finish(again)[0] == 200 and h.finish(later)[0] == 200 and len(h.active_sessions()) == 2


def test_the_memory_of_logouts_says_from_when_it_is_whole(monkeypatch):
    """The mark is written once, with no end, by whatever touches the memory first: a sign-in that begins (with
    that sign-in's own moment, so the sign-in is covered), a logout that is noted, or a reader that finds it
    missing. It is asked only where the provider's logouts are taken and of a sign-in that says when it began."""
    import types as _types
    from fastapi import HTTPException
    from app.core import sso_state
    from app.services import sign_in
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    key = sso_state.LOGGED_OUT_REACH_KEY
    # Found missing by a reader: written as that moment, once.
    h.redis.rows.pop(key)
    assert sso_state.logout_memory_reaches(now=100.0) == 100.0
    assert sso_state.logout_memory_reaches(now=200.0) == 100.0 and h.redis.ttl[key] is None    # once, and no end
    # A logout noted first marks its own moment.
    h.redis.rows.pop(key)
    sso_state.note_logged_out(scope=str(p.id), sid="s-1", at=70.0)
    assert sso_state.logout_memory_reaches(now=300.0) == 70.0
    # A sign-in that begins first marks its own moment: it is covered from its start.
    h.redis.rows.pop(key)
    began = sso_state.begin(provider_id=str(p.id), purpose=sso_state.SIGN_IN, source="203.0.113.9", verifier_hash="h" * 64,
                            now=50.0)
    assert sso_state.logout_memory_reaches(now=400.0) == 50.0 == sso_state.began_at(began)
    # The next sign-in to begin leaves the mark where it is: moved to its own moment, every sign-in still under
    # way would count as begun before the memory, and be refused when another person started theirs.
    sso_state.begin(provider_id=str(p.id), purpose=sso_state.SIGN_IN, source="203.0.113.9", verifier_hash="h" * 64,
                    now=60.0)
    sso_state.note_logged_out(scope=str(p.id), sid="s-2", at=65.0)
    assert sso_state.logout_memory_reaches(now=400.0) == 50.0
    # A mark that cannot be read counts as written now.
    h.redis.rows[key] = "not a moment"
    assert sso_state.logout_memory_reaches(now=500.0) == 500.0

    def held(begun, sid="s-1", **fields):
        return _types.SimpleNamespace(pending=None, provider_sid=sid, provider_sub=None, provider_answered_at=begun,
                                      **fields)
    h.redis.rows[key] = "1000.0"
    for begun, before in ((999.9, True), (1000.0, False), (1000.1, False), (None, False), ("999", False), (True, False)):
        assert sign_in.begun_before_the_logout_memory(p, held(begun)) is before, begun
    assert sign_in.begun_before_the_logout_memory(p, held(1.0, sid=None)) is False               # names nothing
    # From the token of a held step, where the result itself says nothing.
    step = held(None, sid=None)
    step.pending = _types.SimpleNamespace(_provider_sid="s-1", _provider_sub=None, _provider_answered_at=999.0)
    assert sign_in.begun_before_the_logout_memory(p, step) is True
    # Not asked where the provider's logouts are not taken: nothing is read, and nothing written.
    off = _provider(policy={"sso_backchannel_logout": False})
    h.redis.rows.pop(key)
    assert sign_in.begun_before_the_logout_memory(off, held(1.0)) is False and key not in h.redis.rows
    # A store that cannot be reached refuses the sign-in as busy.
    def down(**kw):
        raise sso_state.Unavailable("down")
    monkeypatch.setattr(sso_state, "logout_memory_reaches", down)
    with pytest.raises(HTTPException) as busy:
        sign_in.begun_before_the_logout_memory(p, held(1.0))
    assert busy.value.status_code == 503 and "busy" in busy.value.detail
    assert busy.value.detail == sign_in.PROVIDER_BUSY and busy.value.headers == {"Retry-After": "5"}


def test_every_busy_refusal_of_a_provider_sign_in_is_the_one_answer_with_the_wait():
    """The provider's row held by a save, and the memory of its logouts out of reach where a sign-in is judged:
    three places refuse as busy. Two of them gave no time to come back. They share one answer now, and no other
    503 is written by hand in the pipeline."""
    import inspect
    from app.core import sign_in_lockout
    from app.services import sign_in
    answer = sign_in.provider_busy()
    assert (answer.status_code, answer.detail) == (
        503, "Signing in through your organisation is busy right now. Try again in a moment.")
    assert answer.headers == {"Retry-After": str(sign_in_lockout.BUSY_RETRY_SECONDS)}
    source = inspect.getsource(sign_in)
    assert source.count("raise provider_busy() from None") == 3
    assert source.count("is busy right now") == 3                 # the three sentences, each written once
    for step in (sign_in.hold_the_providers_row, sign_in.logged_out_at_the_provider,
                 sign_in.begun_before_the_logout_memory):
        assert inspect.getsource(step).count("raise provider_busy() from None") == 1, step
    # Every 503 the pipeline raises carries the wait.
    import re
    for raised in re.finditer(r"raise HTTPException\(status_code=503.*?\) from None", source, re.S):
        assert "Retry-After" in raised.group(0), raised.group(0)


@pytest.mark.parametrize("length", [1, 255, 256, 300, 4000])
def test_a_providers_session_id_of_any_length_is_kept_and_its_logout_finds_the_session(monkeypatch, length):
    """OpenID Connect sets no limit on a session id, and the column it is kept in has one. Kept whole, an id
    longer than the column failed the commit of every sign-in through that provider. A long id is kept as its
    hash, at the sign-in and at the logout alike: the session is recorded, the logout that names it ends it and
    no other, and a sign-in held while the logout came in is refused."""
    import hashlib
    from app.core import sso_state
    from app.core.models import SsoSession
    from app.services import sso_sign_in
    alice, p = _user(), _provider()
    h = Sessions(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    sid = ("s" * length)[:-1] + "x" if length > 1 else "x"
    other = sid[:-1] + "y"                              # differs in its last character only
    kept = sso_sign_in.kept_sid(sid)
    assert len(kept) <= SsoSession.__table__.c.idp_sid.type.length == sso_sign_in.SID_WIDTH == 255
    if length <= 255:
        assert kept == sid
    else:
        assert kept == "sha256:" + hashlib.sha256(sid.encode()).hexdigest() and len(kept) == 71
    _signed_in(h, p, sid=sid)
    _signed_in(h, p, sid=other)
    waiting, _ = _sign_in(h, p, sid=sid)
    assert sorted(r.idp_sid for r in h.sso_sessions()) == sorted([kept, sso_sign_in.kept_sid(other)])
    assert kept != sso_sign_in.kept_sid(other)
    status, body = h.logout(p, h.logout_token(sid=sid, sub="subject-1"))
    assert status == 200 and body == {}, body
    ended = [s for s in h.active_sessions() if not s.is_active]
    assert len(ended) == 1 and [r for r in h.sso_sessions() if r.session_id == ended[0].id][0].idp_sid == kept
    assert sso_state.logged_out_since(scope=str(p.id), sid=kept) is not None
    assert h.finish(waiting)[0] == 401                  # the sign-in held meanwhile came through that session


def test_what_is_no_session_id_is_kept_as_none():
    from app.services import sso_sign_in
    for nothing in (None, "", 7, True, ["s"], {"sid": "s"}, b"s"):
        assert sso_sign_in.kept_sid(nothing) is None, nothing
    # Another script: counted in characters, as the column counts them, and hashed over its UTF-8.
    import hashlib
    wide = "\u00fc" * 255
    assert sso_sign_in.kept_sid(wide) == wide
    longer = "\u00fc" * 256
    assert sso_sign_in.kept_sid(longer) == "sha256:" + hashlib.sha256(longer.encode("utf-8")).hexdigest()
    # Both places an id comes in at make the one form.
    import inspect
    from app.api import sso_router
    assert 'sid = kept_sid(claims.get("sid"))' in inspect.getsource(sso_sign_in)
    assert 'sso.kept_sid(claims.get("sid"))' in inspect.getsource(sso_router._end_what_a_logout_names)
    for module in (sso_sign_in, sso_router):
        assert inspect.getsource(module).count('claims.get("sid")') == 1, module


@pytest.mark.parametrize("step", ["finish", "in_the_accounts_turn"])
@pytest.mark.parametrize("refusal", ["refuse_without_the_provider", "refuse_unless_the_provider_stands",
                                     "refuse_unless_the_account_may_sign_in"])
def test_a_password_stage_refused_for_its_provider_leaves_no_session_of_the_door(monkeypatch, step, refusal):
    """An account held at the password stage after its provider sign-in types the right password: the password
    door writes its session and commits it. Meanwhile the provider logged that session out, was turned off, or
    the identity was unlinked, and the pipeline refuses the sign-in. No token was given, and the door's session
    stayed among the account's. Each of these refusals, where the sign-in is judged first and where it is judged
    again in the account's turn, takes that session with it."""
    import types as _types
    from fastapi import HTTPException
    from app.api import api_server as api
    from app.services import sign_in
    user = _types.SimpleNamespace(id=uuid.uuid4(), username="alice", is_active=True, sessions_ended=0)
    did = []
    db = _types.SimpleNamespace(rollback=lambda: did.append("rolled back"))
    monkeypatch.setattr(sign_in, "delete_session_by_token", lambda db_, token: did.append(("dropped", token)))
    monkeypatch.setattr(sign_in, "hold_the_providers_row", lambda db_, result: None)
    monkeypatch.setattr(api, "_sessions_turn", lambda db_, user_id: None)
    for name in ("refuse_unless_the_account_may_sign_in", "refuse_without_the_provider",
                 "refuse_unless_the_provider_stands"):
        monkeypatch.setattr(sign_in, name, lambda *a, **k: None)

    def refused(*a, **k):
        raise HTTPException(status_code=401, detail="This sign-in cannot be completed; start again.")
    monkeypatch.setattr(sign_in, refusal, refused)
    result = sign_in.SignInResult(user, [sign_in.PASSWORD], "203.0.113.9", session_token="the-doors",
                                  sessions_ended=0, provider_id=str(uuid.uuid4()))
    with pytest.raises(HTTPException) as answer:
        getattr(sign_in, step)(db, result)
    assert answer.value.status_code == 401
    # What the refused sign-in had not committed is rolled back, then the door's session is deleted.
    assert did == ["rolled back", ("dropped", "the-doors")] and result.session_token is None
