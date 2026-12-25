"""Every account and every invitation takes its place under one rule, offline on a real database (PLAN_MAX_USERS;
app/core/host_accounts.py check_a_place, app/api/api_server.py _enforce_user_cap).

A place is an active account or an invitation not yet used. Whatever brings an account into being or back (an
administrator's create, a sign-up, a first sign-in through a provider, a reactivation by PATCH, PUT, the toggle or the
host) and an administrator's invitation each need a free place. An acceptance uses the place its own invitation holds,
and is refused only when the active accounts, its own counted, would be more than the plan allows. A resend takes no
new place. Each path does its own work first and takes the place last, under the places' turn, held to its commit:
the tests below also make a place go meanwhile, between a path's first look and its write, and the write refuses.

The deployment here allows two places: root, an active administrator, holds one, and an invitation from the host
waiting to be used holds the other; bob is suspended. tests/test_account_places_pg.py runs two paths at once on
PostgreSQL. A contract below finds, in app/, every account made and every account set active, and holds each to a
function that takes a place.
"""
import ast
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import PASSWORD, _host, _insert, _person, _rows, world  # noqa: E402,F401

from sqlalchemy.exc import OperationalError  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.api import sso_router  # noqa: E402
from app.api import user_management_api as um  # noqa: E402
from app.core import account_limits, host_accounts, invitations  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import security, sign_in_lockout  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.services import sign_in, sso_groups  # noqa: E402
from app.services import sso_sign_in as sso  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
PEPPER = "p" * 48
FULL = "Your plan allows up to 2 user account(s) and you already have 2. Upgrade your plan or deactivate a user."
INVITATION_FULL = ("This deployment has no place left for another person: your plan allows up to 2 user account(s), "
                   "and 1 active account(s) and 1 invitation(s) waiting to be used take them all. Revoke an "
                   "invitation or deactivate a user.")
ACCEPT_FULL = "This invitation cannot be completed right now."
SIGNUP_FULL = "Sign-ups are not available right now."
POLICY = {"invite_enabled": True, "signup_enabled": True, "email_requirement": "optional",
          "login_identifier": "username", "invite_ttl_hours": 24}


def _raw(endpoint):
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__
    return endpoint


def _req():
    return SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.9"), url=SimpleNamespace(path="/"),
                           method="POST", state=SimpleNamespace())


def _as(w, who, route, **kw):
    """``route``'s handler, as the app calls it, for the account ``who``, in a session of its own."""
    with w.factory() as db:
        return run_coroutine(_raw(route)(current_user=db.get(m.User, who), db=db, **kw))


def _refused(call):
    with pytest.raises(api.HTTPException) as refused:
        call()
    return refused.value.status_code, refused.value.detail


def _places(w):
    """(active accounts, invitations not yet used), as the plan counts them."""
    with w.factory() as db:
        return host_accounts.places_taken(db)


def _quiet(monkeypatch):
    """What the paths need that is not the database: the policy that lets each run, a pepper, no rate limit, and the
    grants, emails and notices after the commit left out."""
    from app.core import endpoint_permissions, rate_limiter
    monkeypatch.setattr(api, "_account_policy", lambda db: dict(POLICY))
    monkeypatch.setattr(api, "_invite_pepper", lambda: PEPPER)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda *a, **kw: (True, 0, 0))
    monkeypatch.setattr(endpoint_permissions, "grant_default_permissions_for_role", lambda *a, **k: [])
    monkeypatch.setattr(api, "_fire_action_email", lambda *a, **k: None)


@pytest.fixture
def full(world, capsys, monkeypatch):
    """Two places, both taken: root (an active administrator) and an invitation from the host waiting to be used.
    bob is suspended."""
    w = world
    monkeypatch.setattr(settings, "plan_max_users", 2)
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN)
    w.bob = _person(w, "bob", active=False)
    made, code, _err = _host(capsys, "invite", "--email", "invited@example.com", "--ttl-hours", "24")
    assert code == 0, made
    w.token, w.invited = made["token"], made["username"]
    _quiet(monkeypatch)
    assert _places(w) == (1, 1)
    return w


def _create(w, name):
    return _as(w, w.root, api.create_user, user_create=api.UserCreate(username=name, password=PASSWORD),
               request=_req())


def _signup(w, name):
    with w.factory() as db:
        return run_coroutine(api.self_signup(payload=api.SignupRequest(username=name, password=PASSWORD),
                                             request=_req(), db=db))


def _accept(w, token):
    with w.factory() as db:
        return run_coroutine(api.accept_invite(token=token, payload=api.InviteAccept(password=PASSWORD),
                                               request=_req(), db=db))


def _invite(w, name):
    return _as(w, w.root, api.create_invite, payload=api.InviteCreate(username=name), request=_req())


def _provider(w):
    with w.factory() as db:
        row = m.SsoProvider(id=uuid.uuid4(), state="enabled", kind="oidc", name="contoso", label="Contoso",
                            issuer="https://contoso.example/", client_id="c", client_secret_enc="e", policy=None)
        db.add(row)
        db.commit()
        return row.id


def _answer(subject, email):
    return sso.ProviderAnswer(claims={"sub": subject, "email": email}, subject=subject,
                              issuer="https://contoso.example/", tenant_id=None, email=email, email_verified=True,
                              display_name=None, auth_time=None)


def _first_sign_in(w, provider, subject, email, monkeypatch):
    """An account made at its first sign-in through a restricted provider: the provider's groups applied, then its
    place taken and the transaction committed, as the callback does (app/api/sso_router.py sign_in_callback)."""
    monkeypatch.setattr(sso.sso_policy, "is_restricted", lambda *a, **k: True)
    with w.factory() as db:
        row = db.get(m.SsoProvider, provider)
        answer = _answer(subject, email)
        made = sso._create_account(db, row, answer, sso.policy_of(row))
        sso_groups.apply(db, row, made.user, answer)
        sso.take_its_place(db, made)
        db.commit()
        return made.user.username


def _accept_through(w, provider, token, subject, email, monkeypatch):
    """The invitation ``token`` names accepted through the provider, as the tab that started the sign-in finishes it
    (app/api/sso_router.py finish_invitation); the username of the account made. A refusal is that route's 409."""
    monkeypatch.setattr(sso, "address_refusal", lambda: None)
    with w.factory() as db:
        inv = db.query(m.AccountInvitation).filter(
            m.AccountInvitation.token_prefix == invitations.token_prefix(token)).one()
        kept = {**sso.answer_record(_answer(subject, email)), "groups": None, "groups_overage": False}
        handover = SimpleNamespace(provider_id=str(provider), purpose="sign_in", user_id="", ended=None,
                                   invitation={"invitation_id": str(inv.id), "answer": kept})
        sso_router.finish_invitation(db, handover, client_ip="192.0.2.9")
        return db.get(m.User, uuid.UUID(handover.user_id)).username


def _kept_out(code):
    """finish_invitation's refusal for ``code``."""
    return 409, {"reason": code, "message": sso.reason_text(code)}


def _refusal(call):
    with pytest.raises(sso.Refusal) as refused:
        call()
    return refused.value.code, refused.value.detail


def _audit_reasons(w, action):
    return [r["details"].get("reason") for r in _rows(w, "audit_logs", action=action)]


def _active(w, uid):
    return _rows(w, "users", id=uid)[0]["is_active"]


# --------------------------------------------------------------------------- refused when full

def test_an_administrators_create_is_refused_when_an_invitation_holds_the_last_place(full):
    assert _refused(lambda: _create(full, "carol")) == (400, FULL)
    assert _rows(full, "users", username="carol") == [] and _places(full) == (1, 1)


@pytest.mark.parametrize("how", ["patch", "put", "toggle"])
def test_a_reactivation_is_refused_when_full_and_nothing_of_the_request_is_kept(full, how):
    if how == "patch":
        call = lambda: _as(full, full.root, api.update_user, user_id=full.bob,  # noqa: E731
                           user_update=api.UserUpdate(is_active=True, role=m.RoleEnum.EXTERNAL), request=_req())
    elif how == "put":
        call = lambda: _as(full, full.root, um.update_user, user_id=full.bob,  # noqa: E731
                           update_data=um.UserUpdateRequest(is_active=True, role=m.RoleEnum.EXTERNAL), request=_req())
    else:
        call = lambda: _as(full, full.root, um.toggle_user_active, user_id=full.bob, request=_req())  # noqa: E731
    assert _refused(call) == (400, FULL)
    (bob,) = _rows(full, "users", id=full.bob)
    assert bob["is_active"] is False and bob["role"] == m.RoleEnum.USER, "the role changed with it is undone too"
    assert _places(full) == (1, 1)
    assert [r for r in _rows(full, "audit_logs") if r["resource_id"] == str(full.bob)] == []


def test_the_host_reactivation_is_refused_in_its_own_words(full, capsys):
    answer, code, _err = _host(capsys, "reactivate", "--username", "bob", "--confirm-username", "bob")
    assert code == 2 and answer["full"] is True
    assert answer["error"] == host_accounts.FULL_PLACES.format(cap=2, accounts=1, pending=1) + " Nothing was changed."
    assert _active(full, full.bob) is False


def test_a_sign_up_is_refused_when_full(full):
    assert _refused(lambda: _signup(full, "dora")) == (503, SIGNUP_FULL)
    assert _rows(full, "users", username="dora") == [] and _audit_reasons(full, "account_self_signup_failed") == [
        "user_cap"]


def test_a_first_sign_in_account_is_refused_when_full(full, monkeypatch):
    provider = _provider(full)
    assert _refusal(lambda: _first_sign_in(full, provider, "s-erin", "erin@example.com", monkeypatch)) == (
        sso.ACCOUNT_LIMIT, "user_cap")
    assert _rows(full, "users", username="erin") == [] and _rows(full, "external_identities") == []


def test_an_administrators_invitation_takes_a_place_and_is_refused_when_full(full):
    assert _refused(lambda: _invite(full, "frank")) == (400, INVITATION_FULL)
    assert [r["username"] for r in _rows(full, "account_invitations")] == [full.invited]
    assert _places(full) == (1, 1)


def test_an_administrators_invitation_holds_a_place_once_made(world, monkeypatch):
    """With a place free the invitation is made, and holds it: an account made after it finds the deployment full,
    and the invitation's own acceptance still finds its place."""
    w = world
    monkeypatch.setattr(settings, "plan_max_users", 2)
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN)
    _quiet(monkeypatch)
    made = _invite(w, "gina")
    assert made["status"] == "pending" and _places(w) == (1, 1)
    assert _refused(lambda: _create(w, "hank")) == (400, FULL)
    assert _refused(lambda: _signup(w, "hank")) == (503, SIGNUP_FULL)
    assert _accept(w, made["token"]) == {"ok": True, "username": "gina"}
    assert _places(w) == (2, 0)


# --------------------------------------------------------------------------- what passes when full

def test_the_invitations_own_acceptance_uses_its_place(full):
    assert _accept(full, full.token) == {"ok": True, "username": full.invited}
    assert _places(full) == (2, 0)


def test_the_invitations_own_acceptance_through_a_provider_uses_its_place(full, monkeypatch):
    provider = _provider(full)
    assert _accept_through(full, provider, full.token, "s-invited", "invited@example.com", monkeypatch) == full.invited
    assert _places(full) == (2, 0)
    (identity,) = _rows(full, "external_identities")
    assert identity["subject"] == "s-invited"


def test_an_acceptance_through_a_provider_takes_its_place_after_its_groups_and_just_before_its_commit(
        full, monkeypatch):
    """The places' turn is the last lock the acceptance takes: the provider's groups are applied first (they write
    memberships, which lock the departments' rows), then the place is taken, then the transaction commits."""
    provider = _provider(full)
    order = []
    real_apply, real_cap = sso_groups.apply, api._enforce_user_cap
    monkeypatch.setattr(sso_groups, "apply", lambda *a, **k: order.append("groups") or real_apply(*a, **k))
    monkeypatch.setattr(api, "_enforce_user_cap",
                        lambda db, **kw: order.append(("place", kw.get("written", False))) or real_cap(db, **kw))

    def committed(_conn):
        order.append("commit")
    sa.event.listen(full.engine, "commit", committed)
    try:
        _accept_through(full, provider, full.token, "s-invited", "invited@example.com", monkeypatch)
    finally:
        sa.event.remove(full.engine, "commit", committed)
    assert order[:4] == [("place", False), "groups", ("place", True), "commit"], order


def test_an_administrators_invitation_is_sent_again_when_full(world, monkeypatch):
    w = world
    monkeypatch.setattr(settings, "plan_max_users", 2)
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN)
    _quiet(monkeypatch)
    made = _invite(w, "ivy")
    assert _places(w) == (1, 1)                              # full now
    again = _as(w, w.root, api.resend_invite, invite_id=made["id"], request=_req())
    assert again["username"] == "ivy" and again["token"] != made["token"]
    assert _places(w) == (1, 1), "the old one revoked, the new one in its place: no new place"
    assert _accept(w, again["token"]) == {"ok": True, "username": "ivy"}


# --------------------------------------------------------------------------- an acceptance over the plan

def _an_invitation_made_before(w, username, email):
    """An invitation waiting to be used, made when invitations held no place (an earlier release): written as it
    stands, whatever the places."""
    token, prefix = invitations.mint_invite()
    now = datetime.utcnow()
    _insert(w, "account_invitations", username=username, email=email, role="user", token_prefix=prefix,
            token_hash=invitations.hash_invite_token(token, PEPPER), created_at=now,
            expires_at=now + timedelta(hours=1), made_by_host=True)
    return token


def test_an_acceptance_whose_account_would_put_the_active_accounts_over_is_refused(full, monkeypatch):
    jack = _person(full, "jack")                             # two active accounts: the plan's two places
    assert _places(full) == (2, 1)
    assert _refused(lambda: _accept(full, full.token)) == (503, ACCEPT_FULL)
    assert _audit_reasons(full, "account_invitation_accept_failed") == ["user_cap"]
    assert _rows(full, "users", username=full.invited) == [] and _places(full) == (2, 1)
    provider = _provider(full)
    assert _refused(lambda: _accept_through(full, provider, full.token, "s-invited", "invited@example.com",
                                            monkeypatch)) == _kept_out(sso.ACCOUNT_LIMIT)
    assert _audit_reasons(full, "account_invitation_accept_failed") == ["user_cap", "user_cap"]
    assert _rows(full, "users", username=full.invited) == [] and _rows(full, "external_identities") == []
    # The control: with jack suspended the place is there again, and the invitation is accepted.
    with full.factory() as db:
        db.get(m.User, jack).is_active = False
        db.commit()
    assert _accept(full, full.token) == {"ok": True, "username": full.invited}


def test_two_invitations_made_before_cannot_both_be_accepted_over_the_plan(world, monkeypatch):
    """Two invitations an earlier release made while root held one of two places: each acceptance is judged alone,
    so the first takes the place and the second is refused."""
    w = world
    monkeypatch.setattr(settings, "plan_max_users", 2)
    _person(w, "root", role=m.RoleEnum.ADMIN)
    _quiet(monkeypatch)
    first = _an_invitation_made_before(w, "kim", "kim@example.com")
    second = _an_invitation_made_before(w, "lou", "lou@example.com")
    assert _accept(w, first) == {"ok": True, "username": "kim"}
    assert _refused(lambda: _accept(w, second)) == (503, ACCEPT_FULL)
    assert _places(w) == (2, 1)


# --------------------------------------------------------------------------- a place gone meanwhile

def _meanwhile(w, monkeypatch, write):
    """Between a path's first look and its write (as its password is hashed, or one nobody knows is made), ``write``
    is committed by another session: a place taken meanwhile, as another process would take it."""
    real, real_unknown = security.hash_password, security.hash_nobody_knows
    done = []

    def meanwhile():
        if not done:
            done.append(True)
            with w.factory() as other:
                write(other)
                other.commit()

    def hashed(password, *a, **k):
        meanwhile()
        return real(password, *a, **k)
    monkeypatch.setattr(security, "hash_password", hashed)
    monkeypatch.setattr(security, "hash_nobody_knows", lambda: (meanwhile(), real_unknown())[1])
    from app.services import auth_service
    monkeypatch.setattr(auth_service, "hash_password", hashed)
    return done


def _an_invitation(db):
    token, prefix = invitations.mint_invite()
    db.add(m.AccountInvitation(username="meanwhile", email=None, role="user", token_prefix=prefix,
                               token_hash=invitations.hash_invite_token(token, PEPPER),
                               expires_at=datetime.utcnow() + timedelta(hours=1), made_by_host=True))


def _an_account(db):
    db.add(m.User(id=uuid.uuid4(), username="meanwhile", email=None, password_hash="x", role=m.RoleEnum.USER,
                  is_active=True, is_locked=False))


@pytest.mark.parametrize("path", ["create", "signup", "first_sign_in"])
def test_a_place_taken_meanwhile_is_counted_as_the_account_is_written(world, monkeypatch, path):
    """One place free when the path first looks; an invitation takes it while the password is hashed. The path's
    write counts again, last, and refuses: nothing is written."""
    w = world
    monkeypatch.setattr(settings, "plan_max_users", 2)
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN)
    _quiet(monkeypatch)
    provider = _provider(w)
    done = _meanwhile(w, monkeypatch, _an_invitation)
    if path == "create":
        assert _refused(lambda: _create(w, "mona")) == (400, FULL)
    elif path == "signup":
        assert _refused(lambda: _signup(w, "mona")) == (503, SIGNUP_FULL)
        assert _audit_reasons(w, "account_self_signup_failed") == ["user_cap"]
    else:
        assert _refusal(lambda: _first_sign_in(w, provider, "s-mona", "mona@example.com", monkeypatch)) == (
            sso.ACCOUNT_LIMIT, "user_cap")
        assert _rows(w, "external_identities") == []
    assert done, "the place was taken between the first look and the write"
    assert [r["username"] for r in _rows(w, "users")] == ["root"] and _places(w) == (1, 1)


@pytest.mark.parametrize("path", ["create", "signup", "first_sign_in"])
def test_the_control_with_nothing_taken_meanwhile_the_account_is_made(world, monkeypatch, path):
    w = world
    monkeypatch.setattr(settings, "plan_max_users", 2)
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN)
    _quiet(monkeypatch)
    provider = _provider(w)
    if path == "create":
        assert _create(w, "nina").username == "nina"
    elif path == "signup":
        assert _signup(w, "nina")["ok"] is True
    else:
        assert _first_sign_in(w, provider, "s-nina", "nina@example.com", monkeypatch) == "nina"
    assert _places(w) == (2, 0)


@pytest.mark.parametrize("through", ["form", "provider"])
def test_an_account_made_meanwhile_is_counted_as_the_acceptance_is_written(full, monkeypatch, through):
    """The invitation's place is there when the acceptance first looks; an account is made over the plan while the
    password is hashed. The acceptance counts the active accounts again as it is written, and refuses."""
    provider = _provider(full)
    done = _meanwhile(full, monkeypatch, _an_account)
    if through == "form":
        assert _refused(lambda: _accept(full, full.token)) == (503, ACCEPT_FULL)
        assert _audit_reasons(full, "account_invitation_accept_failed") == ["user_cap"]
    else:
        assert _refused(lambda: _accept_through(full, provider, full.token, "s-invited", "invited@example.com",
                                                monkeypatch)) == _kept_out(sso.ACCOUNT_LIMIT)
        assert _audit_reasons(full, "account_invitation_accept_failed") == ["user_cap"]
    assert done and _rows(full, "users", username=full.invited) == []
    assert _places(full) == (2, 1), "the invitation is still waiting, unused"


def test_an_invitation_made_meanwhile_is_counted_as_the_reactivation_is_written(world, monkeypatch):
    """A reactivation counts once, as it is written (after the account's sessions turn): an invitation that takes
    the last place before that is counted."""
    w = world
    monkeypatch.setattr(settings, "plan_max_users", 2)
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN)
    w.bob = _person(w, "bob", active=False)
    _quiet(monkeypatch)
    real = api._sessions_turn
    done = []

    def an_invitation_first(db, user_id):
        real(db, user_id)
        if not done:
            done.append(True)
            with w.factory() as other:
                _an_invitation(other)
                other.commit()
    monkeypatch.setattr(api, "_sessions_turn", an_invitation_first)
    assert _refused(lambda: _as(w, w.root, um.toggle_user_active, user_id=w.bob, request=_req())) == (400, FULL)
    assert done and _active(w, w.bob) is False


# --------------------------------------------------------------------------- the turn held longer than a path waits

class _LockNotAvailable(Exception):
    """What PostgreSQL's driver raises when a lock's wait runs out (lock_not_available)."""
    pgcode = "55P03"


@pytest.fixture
def held(world, capsys, monkeypatch):
    """A place free (three: root, an invitation from the host waiting, one more; bob suspended), and the places' turn
    held by another process for longer than a web route waits for it: the short wait runs out."""
    w = world
    monkeypatch.setattr(settings, "plan_max_users", 3)
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN)
    w.bob = _person(w, "bob", active=False)
    made, code, _err = _host(capsys, "invite", "--email", "invited@example.com", "--ttl-hours", "24")
    assert code == 0, made
    w.token, w.invited = made["token"], made["username"]
    _quiet(monkeypatch)
    w.waited, short = [], []
    real_wait = sign_in.with_a_short_wait

    def a_short_wait(db, take):
        short.append(True)
        try:
            return real_wait(db, take)
        finally:
            short.pop()

    def ran_out(db):
        w.waited.append("with the short wait" if short else "with the connection's wait")
        raise OperationalError("SELECT pg_advisory_xact_lock(:c, :k)", {}, _LockNotAvailable())
    monkeypatch.setattr(sign_in, "with_a_short_wait", a_short_wait)
    monkeypatch.setattr(host_accounts, "take_the_places_turn", ran_out)
    assert _places(w) == (1, 1)
    return w


def _busy(call):
    """The busy answer a web route gives: 503, the words, the wait."""
    with pytest.raises(api.HTTPException) as refused:
        call()
    assert refused.value.headers == {"Retry-After": str(sign_in_lockout.BUSY_RETRY_SECONDS)}
    return refused.value.status_code, refused.value.detail


@pytest.mark.parametrize("path", ["create", "patch", "put", "toggle", "invite", "signup", "accept", "first_sign_in",
                                  "provider_acceptance", "host"])
def test_a_path_that_finds_the_turn_held_longer_than_it_waits_is_answered_busy_and_writes_nothing(
        held, capsys, monkeypatch, path):
    w = held
    # An administrator's change is answered in the vault's words; a sign-up and an acceptance, which a person makes
    # at the sign-in page, in the sign-in's.
    busy = (503, api.BUSY_TRY_AGAIN)
    signing_in_busy = (503, sign_in.BUSY)
    assert busy != signing_in_busy
    if path == "create":
        assert _busy(lambda: _create(w, "carol")) == busy
    elif path in ("patch", "put", "toggle"):
        if path == "patch":
            call = lambda: _as(w, w.root, api.update_user, user_id=w.bob,  # noqa: E731
                               user_update=api.UserUpdate(is_active=True), request=_req())
        elif path == "put":
            call = lambda: _as(w, w.root, um.update_user, user_id=w.bob,  # noqa: E731
                               update_data=um.UserUpdateRequest(is_active=True), request=_req())
        else:
            call = lambda: _as(w, w.root, um.toggle_user_active, user_id=w.bob, request=_req())  # noqa: E731
        assert _busy(call) == busy
    elif path == "invite":
        assert _busy(lambda: _invite(w, "frank")) == busy
    elif path == "signup":
        assert _busy(lambda: _signup(w, "dora")) == signing_in_busy
        assert _audit_reasons(w, "account_self_signup_failed") == ["busy"]
    elif path == "accept":
        assert _busy(lambda: _accept(w, w.token)) == signing_in_busy
        assert _audit_reasons(w, "account_invitation_accept_failed") == ["busy"]
    elif path == "first_sign_in":
        provider = _provider(w)
        assert _refusal(lambda: _first_sign_in(w, provider, "s-erin", "erin@example.com", monkeypatch)) == (
            sso.BUSY, sso.PLACES_BUSY)
    elif path == "provider_acceptance":
        provider = _provider(w)
        assert _refused(lambda: _accept_through(w, provider, w.token, "s-invited", "invited@example.com",
                                                monkeypatch)) == _kept_out(sso.BUSY)
        assert _audit_reasons(w, "account_invitation_accept_failed") == [sso.PLACES_BUSY]
    else:
        answer, code, _err = _host(capsys, "reactivate", "--username", "bob", "--confirm-username", "bob")
        assert (answer, code) == ({"ok": False, "error": api.BUSY_TRY_AGAIN, "busy": True}, 2)
    if path == "host":
        # The host's command runs off the server's loop: it waits as long as its connection lets it, and a wait
        # that runs out even so is answered busy the same.
        assert w.waited == ["with the connection's wait"], "the host's reactivation waits its connection's own wait"
    else:
        assert w.waited == ["with the short wait"], \
            "the places' turn was asked for once, with a web route's short wait"
    assert sorted(r["username"] for r in _rows(w, "users")) == ["bob", "root"] and _active(w, w.bob) is False
    assert [r["username"] for r in _rows(w, "account_invitations")] == [w.invited] and _places(w) == (1, 1)
    assert _rows(w, "external_identities") == []


@pytest.mark.parametrize("where", ["INSERT INTO users", "UPDATE account_invitations"])
def test_an_acceptance_that_waits_too_long_for_a_row_is_answered_busy_and_writes_nothing(
        world, capsys, monkeypatch, where):
    """A lock held for longer than the acceptance's connection waits, outside the places' turn: the username the person
    chose, being written by another acceptance or a sign-up (the account's insert waits on the name's unique index),
    or the invitation's row, being claimed. The acceptance is answered busy as the places' turn answers it (503, the
    sign-in's words, the wait), not a 500; nothing of it is written, the invitation can still be used, and the
    failure is recorded."""
    w = world
    monkeypatch.setattr(settings, "plan_max_users", 3)
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN)
    made, code, _err = _host(capsys, "invite", "--email", "invited@example.com", "--ttl-hours", "24")
    assert code == 0, made
    _quiet(monkeypatch)
    ran_out = []

    def held(_conn, _cursor, statement, _parameters, _context, _many):
        if statement.startswith(where) and not ran_out:
            ran_out.append(statement.split("(")[0].strip())
            raise OperationalError(statement, {}, _LockNotAvailable())
    sa.event.listen(w.engine, "before_cursor_execute", held)
    try:
        with w.factory() as db:
            answer = _busy(lambda: run_coroutine(api.accept_invite(
                token=made["token"], payload=api.InviteAccept(password=PASSWORD, username="dora"), request=_req(),
                db=db)))
    finally:
        sa.event.remove(w.engine, "before_cursor_execute", held)
    assert ran_out, "the wait ran out where it was made to"
    assert answer == (503, sign_in.BUSY)
    assert _audit_reasons(w, "account_invitation_accept_failed") == ["busy"]
    assert sorted(r["username"] for r in _rows(w, "users")) == ["root"], "no account was made"
    assert [r["accepted_at"] for r in _rows(w, "account_invitations")] == [None] and _places(w) == (1, 1)
    # The control: tried again once the lock is free, the same acceptance makes the account.
    with w.factory() as db:
        again = run_coroutine(api.accept_invite(token=made["token"], request=_req(), db=db,
                                                payload=api.InviteAccept(password=PASSWORD, username="dora")))
    assert again == {"ok": True, "username": "dora"}


def test_another_database_error_at_the_acceptance_is_not_answered_busy(world, capsys, monkeypatch):
    """Only a lock wait that ran out is the busy answer: any other error of the database passes as it is."""
    w = world
    made, code, _err = _host(capsys, "invite", "--email", "invited@example.com", "--ttl-hours", "24")
    assert code == 0, made
    _quiet(monkeypatch)

    class _Other(Exception):
        pgcode = "57014"                                  # a statement stopped for another reason

    def failed(_conn, _cursor, statement, _parameters, _context, _many):
        if statement.startswith("INSERT INTO users"):
            raise OperationalError(statement, {}, _Other())
    sa.event.listen(w.engine, "before_cursor_execute", failed)
    try:
        with w.factory() as db, pytest.raises(OperationalError):
            run_coroutine(api.accept_invite(token=made["token"], request=_req(), db=db,
                                            payload=api.InviteAccept(password=PASSWORD)))
    finally:
        sa.event.remove(w.engine, "before_cursor_execute", failed)
    assert _audit_reasons(w, "account_invitation_accept_failed") == []


def _held_at(w, where, error):
    """Every statement that starts with ``where`` refused once with the database's ``error``, as the listener on the
    engine raises it; the statements so refused."""
    refused = []

    def held(_conn, _cursor, statement, _parameters, _context, _many):
        if statement.startswith(where) and not refused:
            refused.append(statement.split("(")[0].strip())
            raise OperationalError(statement, {}, error)
    sa.event.listen(w.engine, "before_cursor_execute", held)
    return refused, lambda: sa.event.remove(w.engine, "before_cursor_execute", held)


def test_a_sign_up_that_waits_too_long_for_its_username_is_answered_busy_and_writes_nothing(world, monkeypatch):
    """The username, being written by another sign-up or an acceptance at the same moment (the account's insert waits
    on the name's unique index), held for longer than the sign-up's connection waits: answered busy as the places'
    turn answers a sign-up (503, the sign-in's words, the wait), never by the server's general answer; nothing is
    written and the failure is recorded. Tried again once the lock is free, the sign-up makes the account."""
    w = world
    monkeypatch.setattr(settings, "plan_max_users", 3)
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN)
    _quiet(monkeypatch)
    refused, done = _held_at(w, "INSERT INTO users", _LockNotAvailable())
    try:
        answer = _busy(lambda: _signup(w, "dora"))
    finally:
        done()
    assert refused, "the wait ran out where it was made to"
    assert answer == (503, sign_in.BUSY)
    assert [(r["details"].get("username"), r["details"].get("reason"))
            for r in _rows(w, "audit_logs", action="account_self_signup_failed")] == [("dora", "busy")]
    assert sorted(r["username"] for r in _rows(w, "users")) == ["root"], "no account was made"
    assert _signup(w, "dora") == {"ok": True, "username": "dora"}


def test_another_database_error_at_a_sign_up_is_not_answered_busy(world, monkeypatch):
    w = world
    _quiet(monkeypatch)

    class _Other(Exception):
        pgcode = "57014"

    refused, done = _held_at(w, "INSERT INTO users", _Other())
    try:
        with pytest.raises(OperationalError):
            _signup(w, "dora")
    finally:
        done()
    assert refused and _audit_reasons(w, "account_self_signup_failed") == []


# --------------------------------------------------------------------------- the rule itself

def test_with_no_limit_nothing_is_counted_and_no_turn_is_taken(world):
    seen = []
    sa.event.listen(world.engine, "before_cursor_execute", lambda *a, **k: seen.append(a[2]))
    with world.factory() as db:
        host_accounts.check_a_place(db, -1)
        host_accounts.check_a_place(db, None, own=host_accounts.INVITATION)
    assert seen == []


@pytest.mark.parametrize("own, accounts, pending, refused", [
    (host_accounts.ACCOUNT, 1, 0, False), (host_accounts.ACCOUNT, 1, 1, True), (host_accounts.ACCOUNT, 2, 0, True),
    (host_accounts.INVITATION, 1, 0, False), (host_accounts.INVITATION, 0, 2, True),
    (host_accounts.ACCEPTANCE, 1, 5, False), (host_accounts.ACCEPTANCE, 2, 0, True),
])
def test_what_each_asks_for_is_counted_as_its_rule_says(world, own, accounts, pending, refused):
    """Judged before anything is written (cap 2): an account or an invitation needs a place besides the active
    accounts and the invitations waiting; an acceptance, besides the active accounts alone."""
    for n in range(accounts):
        _person(world, f"a{n}")
    for n in range(pending):
        _insert(world, "account_invitations", username=f"p{n}", email=None, role="user", token_prefix=f"p{n}",
                token_hash=uuid.uuid4().hex, created_at=datetime.utcnow(),
                expires_at=datetime.utcnow() + timedelta(hours=1))
    with world.factory() as db:
        if refused:
            with pytest.raises(host_accounts.NoPlace) as full:
                host_accounts.check_a_place(db, 2, own=own, written=False)
            assert (full.value.accounts, full.value.pending) == (accounts, pending)
        else:
            host_accounts.check_a_place(db, 2, own=own, written=False)


# --------------------------------------------------------------------------- zero-knowledge vaults

def test_a_zero_knowledge_create_counts_the_deployments_vaults_again_last(world, monkeypatch):
    """The plan's zero-knowledge vaults are counted again in the create's transaction, after the owner's own checks:
    a vault another person made meanwhile is counted, and the transaction is rolled back."""
    w = world
    monkeypatch.setattr(settings, "plan_max_zk_vaults", 1)
    ada = _person(w, "ada")
    cy = _person(w, "cy")
    with w.factory() as db:
        for uid in (ada, cy):
            db.get(m.User, uid).zero_knowledge_entitled = True
        db.commit()
    order = []
    monkeypatch.setattr(account_limits, "take_zero_knowledge_turn", lambda db: order.append("zero-knowledge turn"))
    real_size = api._enforce_vault_size
    monkeypatch.setattr(api, "_enforce_vault_size", lambda *a, **k: order.append("size") or real_size(*a, **k))
    with w.factory() as db:
        api._create_in_turn(db, db.get(m.User, ada), 1024, "zero_knowledge")["recheck"]()
        db.rollback()
    assert order == ["size", "zero-knowledge turn"], "the deployment's turn is the last one taken"
    _insert(w, "vaults", owner_id=cy, name="Cy's", type="zero_knowledge", is_active=True, size_limit=1024,
            total_size_bytes=0, file_count=0, team_key_version=1, dek_version=1)
    with w.factory() as db:
        owner = db.get(m.User, ada)
        assert _refused(lambda: api._create_in_turn(db, owner, 1024, "zero_knowledge")["recheck"]()) == (
            400, "Your plan allows up to 1 zero-knowledge vault(s) and you already have 1. Upgrade your plan or "
                 "delete an existing one.")
    # A standard vault is not counted against it, and takes no such turn.
    order.clear()
    with w.factory() as db:
        api._create_in_turn(db, db.get(m.User, ada), 1024, "standard")["recheck"]()
    assert order == ["size"]


def test_a_zero_knowledge_create_that_finds_the_turn_held_longer_than_it_waits_is_answered_busy(world, monkeypatch):
    """The create is answered on the server's loop: the deployment's zero-knowledge turn is waited for with a web
    route's short wait, and a wait that runs out is rolled back and answered busy (503, the vault's words and not
    the sign-in's, the wait). Any other failure of the database is not taken for busy."""
    w = world
    monkeypatch.setattr(settings, "plan_max_zk_vaults", 5)
    ada = _person(w, "ada")
    with w.factory() as db:
        db.get(m.User, ada).zero_knowledge_entitled = True
        db.commit()
    waited, short = [], []
    real_wait = sign_in.with_a_short_wait

    def a_short_wait(db, take):
        short.append(True)
        try:
            return real_wait(db, take)
        finally:
            short.pop()

    failure = [_LockNotAvailable()]

    def ran_out(db):
        waited.append("with the short wait" if short else "with the connection's wait")
        raise OperationalError("SELECT pg_advisory_xact_lock(:c, :k)", {}, failure[0])
    monkeypatch.setattr(sign_in, "with_a_short_wait", a_short_wait)
    monkeypatch.setattr(account_limits, "take_zero_knowledge_turn", ran_out)
    with w.factory() as db:
        rolled_back = []
        real_rollback = db.rollback
        db.rollback = lambda: rolled_back.append(True) or real_rollback()
        owner = db.get(m.User, ada)
        assert _busy(lambda: api._create_in_turn(db, owner, 1024, "zero_knowledge")["recheck"]()) == (
            503, api.BUSY_TRY_AGAIN)
        assert rolled_back, "the transaction was rolled back"
    assert waited == ["with the short wait"], "the zero-knowledge turn was asked for with a web route's short wait"
    failure[0] = Exception("the connection went away")
    with w.factory() as db:
        owner = db.get(m.User, ada)
        with pytest.raises(OperationalError):
            api._create_in_turn(db, owner, 1024, "zero_knowledge")["recheck"]()


def test_the_zero_knowledge_turn_has_a_class_of_its_own():
    from app.core import one_at_a_time
    import inspect
    listed = inspect.getsource(one_at_a_time)
    assert account_limits.ZERO_KNOWLEDGE_LOCK[0] == 0x7a6b and "#   0x7a6b  app/core/account_limits.py" in listed
    assert account_limits.ZERO_KNOWLEDGE_LOCK[0] not in (account_limits.VAULTS_LOCK, host_accounts.PLACES_LOCK[0])


# --------------------------------------------------------------------------- the indexes

INDEXES = {"idx_user_active", "idx_account_invitation_unused", "idx_account_invitation_unused_email"}


def test_the_places_indexes_are_made_when_missing_and_made_again_change_nothing(world):
    def made():
        with world.engine.connect() as c:
            return {name for name in c.execute(sa.text("SELECT name FROM sqlite_master WHERE type = 'index'")
                                               ).scalars() if name in INDEXES}
    with world.engine.begin() as c:
        for name in INDEXES:
            c.execute(sa.text(f"DROP INDEX IF EXISTS {name}"))
    assert made() == set()
    for _ in range(2):
        with world.engine.begin() as c:
            for statement in host_accounts.PLACES_INDEXES:
                c.execute(sa.text(statement))
    assert made() == INDEXES
    _person(world, "ada")
    with world.factory() as db:
        assert host_accounts.places_taken(db) == (1, 0)


def test_the_start_makes_the_places_indexes_and_the_models_declare_them():
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    start = source[source.index("def _run_lightweight_migrations"):]
    assert "*_places_indexes()," in start[:start.index("for stmt in statements")]
    assert api._places_indexes() == host_accounts.PLACES_INDEXES
    declared = {i.name for t in (m.User.__table__, m.AccountInvitation.__table__) for i in t.indexes}
    for statement in host_accounts.PLACES_INDEXES:
        name = statement.split("IF NOT EXISTS ")[1].split()[0]
        assert name in declared, name


def test_a_fresh_database_and_an_upgraded_one_hold_the_same_places_indexes():
    """create_all builds each index from the model on a fresh database, the start's statement on an upgraded one
    (which never changes an index already there): the two say the same, column, expression and rows, on both
    databases."""
    from sqlalchemy.dialects import postgresql, sqlite
    from sqlalchemy.schema import CreateIndex
    declared = {i.name: i for t in (m.User.__table__, m.AccountInvitation.__table__) for i in t.indexes}
    for statement in host_accounts.PLACES_INDEXES:
        name = statement.split("IF NOT EXISTS ")[1].split()[0]
        for dialect in (postgresql.dialect(), sqlite.dialect()):
            assert str(CreateIndex(declared[name]).compile(dialect=dialect)) == statement.replace(
                " IF NOT EXISTS", ""), (name, dialect.name)
    # Each holds only what the places count reads: the active accounts, the invitations not yet used.
    assert {s.split("IF NOT EXISTS ")[1].split()[0]: s.split(" WHERE ")[1] for s in host_accounts.PLACES_INDEXES} == {
        "idx_user_active": "is_active = true",
        "idx_account_invitation_unused": "accepted_at IS NULL AND revoked_at IS NULL",
        "idx_account_invitation_unused_email": "accepted_at IS NULL AND revoked_at IS NULL"}


# --------------------------------------------------------------------------- the contract

# Writes of is_active that are not an account's: (module, function, target).
NOT_AN_ACCOUNT = {("app/api/api_server.py", "grant_device_vault_endpoint", "grant.is_active"),
                  ("app/api/ecc_router.py", "grant_member_key", "existing.is_active"),
                  ("app/api/ecc_router.py", "put_vault_index_key", "off.is_active")}
# Each place an account is made or set active, and the function it is in: what the contract holds to the rule. A new
# one fails here until it is added, once its function takes a place.
EXPECTED = {
    ("app/api/api_server.py", "_accept_invite", "User("),                 # accept_invite's body
    ("app/api/api_server.py", "_self_signup", "User("),                   # self_signup's body
    ("app/api/api_server.py", "update_user", "user.is_active"),
    ("app/services/auth_service.py", "create_user", "User("),
    ("app/services/sso_sign_in.py", "_create_account", "User("),
    ("app/services/sso_sign_in.py", "accept_invitation", "User("),
    ("app/api/user_management_api.py", "set_account_active", "user.is_active"),
    ("app/api/api_server.py", "create_invite", "AccountInvitation("),
    ("app/api/api_server.py", "resend_invite", "AccountInvitation("),
    ("app/core/host_accounts.py", "make_invitation", "AccountInvitation("),
    ("app/core/rooms.py", "_make_guest", "User("),
}
# An account that takes no place: a secure room's guest, made by the room's invitation, which places_taken leaves out
# while it stays an account from outside; the rooms' guest ceilings count it instead (test_rooms_core pins both).
NO_PLACE = {("app/core/rooms.py", "_make_guest")}
# An invitation made in place of one waiting, in the same transaction (a resend): no new place.
REPLACES_ONE = {("app/api/api_server.py", "resend_invite")}
# An account made at a provider's sign-in, by the function named, whose caller takes its place (sso_sign_in
# take_its_place) once the provider's groups are applied, just before the caller's commit: the function and what
# calls it.
TAKEN_BY_THE_CALLER = {("app/services/sso_sign_in.py", "_create_account"): "resolve_account",
                       ("app/services/sso_sign_in.py", "accept_invitation"): "accept_invitation"}


def _called(call) -> str:
    return call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", None)


def _own_calls(function) -> list:
    """The calls of ``function``'s own body, in the order they stand: not those of a function or lambda defined in it
    (which may never be called)."""
    found, stack = [], list(ast.iter_child_nodes(function))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        if isinstance(node, ast.Call):
            found.append(node)
        stack.extend(ast.iter_child_nodes(node))
    return sorted(found, key=lambda c: (c.lineno, c.col_offset))


def _written_in(node) -> bool:
    """Whether ``node`` is a value written into the source (-1, None, a number), not one read from the plan."""
    return isinstance(node, ast.Constant) or (isinstance(node, ast.UnaryOp) and isinstance(node.operand, ast.Constant))


def _a_place_counted_with_its_write(call, *, invitation=False) -> bool:
    """Whether ``call`` takes a place under the places' turn with the caller's own write counted: _enforce_user_cap
    told written=True (an invitation: and own="invitation"); check_a_place not told written=False, with the plan's cap
    (never one written in); take_its_place (an account made at a provider's sign-in)."""
    name, kw = _called(call), {k.arg: k.value for k in call.keywords}

    def told(key, value):
        return isinstance(kw.get(key), ast.Constant) and kw[key].value == value and type(kw[key].value) is type(value)
    if name == "take_its_place":
        return not invitation
    if name == "_enforce_user_cap":
        return told("written", True) and (not invitation or told("own", "invitation"))
    if name == "check_a_place":
        cap = call.args[1] if len(call.args) > 1 else kw.get("cap")
        if cap is None or _written_in(cap):
            return False
        return not told("written", False) and (not invitation or getattr(kw.get("own"), "attr", None) == "INVITATION")
    return False


def _refusal_lines(function, call) -> set:
    """The lines of the except handlers of each try in ``function`` whose body holds ``call``: what runs only when
    the place is refused."""
    lines = set()
    for node in ast.walk(function):
        if isinstance(node, ast.Try) and any(call in ast.walk(s) for s in node.body):
            for handler in node.handlers:
                lines.update(range(handler.lineno, handler.end_lineno + 1))
    return lines


def _taken_last(function, call) -> bool:
    """Whether, after ``call``, the next call ``function`` makes is the commit: nothing else is called (no other lock
    can be taken) between the place and the commit, but what a refusal of it runs."""
    refusal = _refusal_lines(function, call)
    after = [c for c in _own_calls(function) if (c.lineno, c.col_offset) > (call.end_lineno, call.end_col_offset)
             and c.lineno not in refusal]
    return bool(after) and _called(after[0]) == "commit"


def _takes_a_place(function, site=None, *, invitation=False) -> bool:
    """Whether ``function`` takes a place for what it writes at ``site`` (an account made or set active, an
    invitation made), under the places' turn held to its commit. Either in its own body, after ``site`` and taken
    last (:func:`_taken_last`), with the write counted (:func:`_a_place_counted_with_its_write`); or, for an
    invitation, the turn taken first by take_a_place, with the plan's cap, before the invitation is written under
    it (the host's)."""
    for call in _own_calls(function):
        if (invitation and _called(call) == "take_a_place" and (site is None or call.lineno < site.lineno)
                and len(call.args) > 1 and not _written_in(call.args[1])):
            return True
        if (_a_place_counted_with_its_write(call, invitation=invitation)
                and (site is None or call.lineno > site.end_lineno) and _taken_last(function, call)):
            return True
    return False


def _functions() -> list:
    """[(module, function node)] for every function in app/, nested ones included."""
    found = []
    for path in sorted((ROOT / "app").rglob("*.py")):
        module = path.relative_to(ROOT).as_posix()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found.append((module, node))
    return found


def _the_function(functions, module, name):
    (function,) = [f for mod, f in functions if (mod, f.name) == (module, name)]
    return function


def _hands_to_a_thread(call, name) -> bool:
    """``call`` runs ``name`` in a worker thread (``hash_slots.off_the_loop(name, ...)``), off the event loop: the
    same work, called from the same place."""
    return _called(call) in ("run_in_threadpool", "_hash_off_the_loop", "off_the_loop") and any(
        (isinstance(a, ast.Attribute) and a.attr == name) or (isinstance(a, ast.Name) and a.id == name)
        for a in call.args)


def _callers(functions, name) -> list:
    """[(module, function node, [calls])] for every function in app/ whose own body calls ``name``, itself or in a
    worker thread."""
    found = []
    for module, function in functions:
        calls = [c for c in _own_calls(function) if _called(c) == name or _hands_to_a_thread(c, name)]
        if calls:
            found.append((module, function, calls))
    return found


def _sites():
    """[(module, function, what, node, function node)] for every account made (User(...)), every account set active
    (an assignment to .is_active of anything but False, or an update() of it), and every invitation made, in app/."""
    found = []
    for path in sorted((ROOT / "app").rglob("*.py")):
        module = path.relative_to(ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]

        def inside(node):
            holders = [f for f in functions if f.lineno <= node.lineno <= f.end_lineno]
            return min(holders, key=lambda f: f.end_lineno - f.lineno) if holders else None
        for node in ast.walk(tree):
            what = None
            if isinstance(node, ast.Call):
                called = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
                if called in ("User", "AccountInvitation"):
                    what = called + "("
                elif called == "update" and node.args and isinstance(node.args[0], ast.Dict):
                    for key, value in zip(node.args[0].keys, node.args[0].values):
                        named = key.value if isinstance(key, ast.Constant) else getattr(key, "attr", None)
                        if named == "is_active" and not (isinstance(value, ast.Constant) and value.value is False):
                            what = "update(is_active)"
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if (isinstance(target, ast.Attribute) and target.attr == "is_active"
                            and not (isinstance(node.value, ast.Constant) and node.value.value is False)):
                        what = ast.unparse(target)
            if what is None:
                continue
            function = inside(node)
            found.append((module, function.name if function else None, what, node, function))
    return found


def test_every_account_made_or_set_active_takes_a_place_under_the_turn():
    sites = [s for s in _sites() if (s[0], s[1], s[2]) not in NOT_AN_ACCOUNT]
    assert {(module, name, what) for module, name, what, _n, _f in sites} == EXPECTED
    for module, name, what, node, function in sites:
        if (module, name) in REPLACES_ONE or (module, name) in TAKEN_BY_THE_CALLER or (module, name) in NO_PLACE:
            continue
        assert function is not None and _takes_a_place(function, node, invitation=what == "AccountInvitation("), (
            f"{module}:{name} makes or sets active an account (or makes an invitation) and takes no place after it, "
            f"last before its commit")


def test_an_account_made_at_a_providers_sign_in_takes_its_place_where_its_caller_commits():
    """The functions that make an account at a provider's sign-in commit nothing and leave its place to their caller,
    which takes it (take_its_place) after the provider's groups are applied and last before its commit; and
    take_its_place takes the place, counted with the account."""
    functions = _functions()
    helper = _the_function(functions, "app/services/sso_sign_in.py", "take_its_place")
    assert [c for c in _own_calls(helper) if _called(c) == "_enforce_user_cap"
            and _a_place_counted_with_its_write(c)], "take_its_place takes the place, counted with the account"
    assert [(module, f.name) for module, f, _calls in _callers(functions, "_create_account")] == [
        ("app/services/sso_sign_in.py", "resolve_account")]
    seen = set()
    for (module, name), entry in TAKEN_BY_THE_CALLER.items():
        maker = _the_function(functions, module, name)
        assert not [c for c in _own_calls(maker) if _called(c) == "commit"], f"{name} commits; its caller must"
        callers = _callers(functions, entry)
        assert callers, entry
        for caller_module, caller, calls in callers:
            seen.add((caller_module, caller.name))
            places = [c for c in _own_calls(caller) if _called(c) == "take_its_place"]
            groups = [c for c in _own_calls(caller) if _called(c) == "apply"
                      and getattr(getattr(c.func, "value", None), "id", None) == "sso_groups"]
            assert places and groups, f"{caller_module}:{caller.name} makes an account and takes no place"
            for place in places:
                assert all(place.lineno > c.end_lineno for c in calls + groups), (
                    f"{caller_module}:{caller.name} takes the place before the account is made or its groups applied")
                assert _taken_last(caller, place), f"{caller_module}:{caller.name} calls more after the place"
    assert seen == {("app/api/sso_router.py", "sign_in_callback"), ("app/api/sso_router.py", "finish_invitation")}


def test_only_the_first_administrator_and_a_temporary_one_are_made_without_a_place():
    # The first administrator, made at the start from the configuration, and a temporary administrator, made from the
    # host for a run of the administration on demand (no person: it is counted apart, app/core/run_admins.py). Every
    # other account takes a place.
    without = ("app/core/admin_bootstrap.py", "app/core/run_admins.py")
    for path in sorted((ROOT / "app").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.keyword) and node.arg == "takes_a_place":
                assert path.relative_to(ROOT).as_posix() in without, path
    for rel in without:
        source = (ROOT / rel).read_text(encoding="utf-8")
        assert source.count("takes_a_place=False") == 1, rel
    run_admins = (ROOT / "app" / "core" / "run_admins.py").read_text(encoding="utf-8")
    assert "admin_run_id=run_id" in run_admins


def test_the_first_administrator_is_made_where_the_plan_allows_no_place_and_no_other_account_is(world, monkeypatch):
    """PLAN_MAX_USERS=0 freezes the deployment's accounts, but never keeps out the first administrator, made at the
    start from the configuration: the way in comes first."""
    from app.core.admin_bootstrap import bootstrap_admin
    from app.services.auth_service import AuthService
    monkeypatch.setattr(settings, "plan_max_users", 0)
    monkeypatch.setattr(settings, "admin_username", "first")
    monkeypatch.setattr(settings, "admin_password", PASSWORD)
    monkeypatch.setattr(settings, "admin_email", "first@example.com")
    with world.factory() as db:
        assert bootstrap_admin(db) == "seeded"
    (first,) = _rows(world, "users", username="first")
    assert first["is_active"] is True and first["role"] == m.RoleEnum.ADMIN
    # The control: any other account takes a place, and there is none.
    with world.factory() as db:
        assert _refused(lambda: AuthService(db).create_user(username="second", email=None, password=PASSWORD))[0] == 400
    assert _rows(world, "users", username="second") == []


def test_the_resend_takes_no_new_place_because_it_replaces_one():
    (resend,) = [s for s in _sites() if (s[0], s[1]) in REPLACES_ONE]
    body = ast.unparse(resend[4])
    assert body.index("AccountInvitation.revoked_at: now") < body.index("AccountInvitation(")
    assert "db.commit()" in body[body.index("AccountInvitation("):]


CONTRACT_CASES = '''
def made():
    u = User(username='x')
    db.add(u)
    db.commit()

def taken():
    u = User(username='x')
    _enforce_user_cap(db, written=True)
    db.commit()

def taken_by_the_helper():
    u = User(username='x')
    host_accounts.check_a_place(db, settings.plan_max_users, own=ACCOUNT)
    db.commit()

def refused_then_answered():
    u = User(username='x')
    try:
        _enforce_user_cap(db, written=True)
        db.commit()
    except HTTPException:
        audit(db, reason="user_cap")
        raise

def judged():
    u = User(username='x')
    _enforce_user_cap(db)
    db.commit()

def before_the_write():
    _enforce_user_cap(db, written=True)
    user.is_active = True
    db.commit()

def in_a_function_never_called():
    u = User(username='x')
    def later():
        _enforce_user_cap(db, written=True)
    db.commit()

def with_a_cap_written_in():
    u = User(username='x')
    check_a_place(db, -1)
    db.commit()

def more_after_it():
    u = User(username='x')
    _enforce_user_cap(db, written=True)
    take_vault_turn(db, u.id)
    db.commit()
'''


def test_the_contract_finds_what_it_is_about():
    """Not vacuous: a function that makes an account and takes no place, or takes it where it counts nothing of it
    (before the write, in a function never called, with a cap written in, or before another lock), is found; and so is
    one that takes it last."""
    cases = {f.name: f for f in ast.parse(CONTRACT_CASES).body}

    def decided(name):
        function = cases[name]
        (site,) = [n for n in ast.walk(function) if (isinstance(n, ast.Call) and _called(n) == "User")
                   or (isinstance(n, ast.Assign) and getattr(n.targets[0], "attr", None) == "is_active")]
        return _takes_a_place(function, site)
    assert [name for name in cases if decided(name)] == ["taken", "taken_by_the_helper", "refused_then_answered"]
    assert len([s for s in _sites() if s[2] == "User("]) == 6
