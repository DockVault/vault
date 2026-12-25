"""From the web app's page, registering a device, creating a temporary credential and creating a log access token ask
for the password again. Offline.

The page's session is in a cookie no script can read, so a script that runs on the page cannot take the session away
with it. A device's secret and a temporary credential sign in on their own, from anywhere, after the page has signed
out: a script that could make one would have something to take away after all. So a request the cookie authenticates
gives the password again (and any second factor the account has enrolled) before either is made:

- POST /devices, before a secret is generated;
- POST /auth/temp-credentials, before the credential is created; where the step-up matrix already asked this person
  for a second factor for the same request, nothing more is asked;
- POST /settings/logs, before a token is made: it reads the server's log from anywhere until it is disabled.

A device registered or restored is told to the account's owner as well, whoever asked.

A client that signed in itself and sends its token in an Authorization header is not asked: it holds what signs in
already. A temporary credential's session is not asked either: it cannot give the account's password, and its own
scope decides whether it may make another.

Each account is asked for what it can give (the last part of this file, one test for each kind of account, on a real
database). An account with a password gives it, however it signed in. One with no password it
could type gives a fresh sign-in at its provider in its place. One whose provider cannot confirm it afresh gives its
second factor alone, a passkey included. One that has none either is refused and told who can help: what these make
goes on signing in after the session, so a session alone is not enough. A receipt is spent by the one request it was
earned for: there is no time in which a second request passes without asking.

tests/test_fixed_step_up.py holds what a fixed step-up asks for and how its receipt is checked;
tests/test_sso_reauth.py holds when a provider can confirm an account afresh."""
import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import endpoint_permissions  # noqa: E402
from app.core import fixed_step_up  # noqa: E402
from app.core import second_factor_actions as acts  # noqa: E402
from app.core import second_factor_policy as pol  # noqa: E402
from app.core import session_cookie as sc  # noqa: E402
from app.core.security import create_access_token  # noqa: E402
from test_fixed_step_up import PASSWORD, _enroll_totp, _step_up, _totp_now, db  # noqa: E402,F401 - db: a fixture

pytestmark = pytest.mark.unit

DEVICE = "account.device.register_from_page"
CREDENTIAL = "account.temp_credential.create_from_page"
LOG_TOKEN = "admin.log_token.create_from_page"
SSH_KEY = "account.ssh_key.add"                    # asked of every session, the page's and a script's alike
every_action = pytest.mark.parametrize("action", [DEVICE, CREDENTIAL, LOG_TOKEN, SSH_KEY])


def _token():
    return create_access_token({"sub": "u-1", "username": "ann", "session_token": "st-1", "is_temporary": False,
                                "auth_time": 1700000000, "sign_in_id": "si-1", "amr": ["pwd"]})


def _request(headers=None, cookies=None):
    raw = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    if cookies:
        raw.append((b"cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()).encode("latin-1")))
    return Request({"type": "http", "method": "POST", "path": "/x", "raw_path": b"/x", "query_string": b"",
                    "headers": raw, "scheme": "https", "server": ("vault.example", 443),
                    "client": ("203.0.113.5", 50000)})


def _from_the_page():
    """A request the browser's cookie authenticates, as the web app's page sends it."""
    import jwt
    request = _request({"X-DV-Client": "page", "X-DV-Session": sc.session_id("st-1")})
    held = sc.for_the_cookie(jwt.decode(_token(), options={"verify_signature": False}))
    return _request({"X-DV-Client": "page", "X-DV-Session": sc.session_id("st-1")},
                    cookies={sc.cookie_name(request): held})


def _from_a_script():
    """A request of a client that signed in itself: its token in an Authorization header."""
    return _request({"Authorization": f"Bearer {_token()}"})


def _person(**more):
    return SimpleNamespace(id=uuid.uuid4(), username="ann", role=api.RoleEnum.USER, **more)


# --------------------------------------------------------------------------- which session is the page's

def test_the_pages_session_is_the_one_the_cookie_carries():
    assert api._a_page_session(_from_the_page()) is True
    assert api._a_page_session(_from_a_script()) is False
    assert api._a_page_session(_request()) is False
    assert api._a_page_session(None) is False


def test_a_request_with_a_token_in_its_header_is_a_scripts_whatever_cookie_comes_with_it():
    """The authentication takes the header's token before the cookie's, so the header's holder is who asks."""
    page = _from_the_page()
    both = _request({"Authorization": f"Bearer {_token()}"}, cookies=dict(page.cookies))
    assert api._a_page_session(both) is False


def test_the_page_header_alone_makes_no_page_session():
    """Only the cookie makes the session the page's: a script that sends the page's header and its own token
    holds its token already."""
    assert api._a_page_session(_request({"X-DV-Client": "page", "Authorization": f"Bearer {_token()}"})) is False


# --------------------------------------------------------------------------- when the step-up is asked

@pytest.fixture
def asked():
    seen = []

    def check(db, user, request):
        seen.append(user.username)

    return seen, check


def test_a_page_session_is_asked_and_a_script_is_not(asked):
    seen, check = asked
    api._page_step_up(check, None, _person(), _from_a_script())
    assert seen == []
    api._page_step_up(check, None, _person(), _from_the_page())
    assert seen == ["ann"]


def test_a_temporary_credentials_session_is_not_asked(asked):
    seen, check = asked
    api._page_step_up(check, None, _person(_is_temp_session=True), _from_the_page())
    assert seen == []


@pytest.mark.parametrize("matrix, asks", [
    ({"password": False, "otp": False, "must_enroll": False}, True),
    ({"password": True, "otp": False, "must_enroll": False}, False),
    ({"password": False, "otp": True, "must_enroll": False}, False),
    ({"password": False, "otp": False, "must_enroll": True}, False),
])
def test_nothing_more_is_asked_where_the_matrix_asked_for_the_same_request(monkeypatch, asked, matrix, asks):
    """One request carries one receipt: where the matrix's own step-up took it, the page's asks for no second."""
    seen, check = asked
    read = []

    def requirement(db, user, action):
        read.append(action)
        return matrix, False

    monkeypatch.setattr(api, "_sf_requirement_for", requirement)
    api._page_step_up(check, None, _person(), _from_the_page(), unless_asked_for="temp_credential.create")
    assert read == ["temp_credential.create"]
    assert seen == (["ann"] if asks else [])


def test_the_matrix_is_not_read_for_a_script(monkeypatch, asked):
    seen, check = asked
    monkeypatch.setattr(api, "_sf_requirement_for", lambda *a: pytest.fail("read for a script"))
    api._page_step_up(check, None, _person(), _from_a_script(), unless_asked_for="temp_credential.create")
    assert seen == []


# --------------------------------------------------------------------------- the two step-ups

@pytest.mark.parametrize("action, guard", [(DEVICE, "_page_device_step_up"),
                                           (CREDENTIAL, "_page_temp_credential_step_up"),
                                           (LOG_TOKEN, "_page_log_token_step_up")])
def test_each_is_a_fixed_step_up_that_asks_for_the_password_every_time(action, guard):
    """No toggle of the matrix switches either off, and a route guards each (the boot contract's check). What a person
    makes for themselves takes a passkey alone in place of the password (tests/test_a_touch_is_enough.py); the log
    token is an administrator's step and takes none."""
    assert acts.fixed_policy(action) == (pol.POLICY_PASSWORD_WHERE_POSSIBLE if action == LOG_TOKEN else pol.POLICY_PERSON)
    assert action not in acts.ACTION_KEYS
    assert action in fixed_step_up.GUARDED
    assert getattr(api, guard).action == action
    assert {acts.PAGE_DEVICE_REGISTER, acts.PAGE_TEMP_CREDENTIAL, acts.PAGE_LOG_TOKEN} == {
        DEVICE, CREDENTIAL, LOG_TOKEN}


@pytest.mark.parametrize("enrolled, passkey, possible, wants", [
    (None, False, True, {"password": True, "otp": False, "must_enroll": False}),
    ("totp", False, True, {"password": True, "otp": True, "must_enroll": False}),
    ("email", False, True, {"password": True, "otp": True, "must_enroll": False}),
    (None, True, True, {"password": True, "otp": True, "must_enroll": False}),
    (None, False, False, {"password": False, "otp": False, "must_enroll": True}),
    ("totp", False, False, {"password": False, "otp": True, "must_enroll": False}),
    (None, True, False, {"password": False, "otp": True, "must_enroll": False}),
])
def test_the_policy_asks_for_the_password_part_where_the_account_can_meet_it(enrolled, passkey, possible, wants):
    """The password part for every account that can meet it, the factor part for every account that has a factor,
    and a refusal for one that can give neither: never a requirement that asks for nothing."""
    for action in (DEVICE, CREDENTIAL, LOG_TOKEN):
        assert pol.resolve_fixed_requirement(acts.fixed_policy(action), active_method=enrolled, has_passkey=passkey,
                                             password_possible=possible) == wants


def test_the_policy_is_one_of_the_fixed_ones_and_says_what_it_asks_for():
    assert {pol.POLICY_PASSWORD_WHERE_POSSIBLE, pol.POLICY_PERSON} <= set(pol.FIXED_POLICIES)
    said = {row["key"]: row["requires"] for row in fixed_step_up.describe()}
    assert said[LOG_TOKEN] == fixed_step_up.REQUIRES[pol.POLICY_PASSWORD_WHERE_POSSIBLE]
    assert said[LOG_TOKEN].startswith("Always: your password, or a sign-in at your organisation")
    assert said[DEVICE] == said[CREDENTIAL] == fixed_step_up.REQUIRES[pol.POLICY_PERSON]
    assert said[DEVICE].startswith("Always: a passkey that can sign you in alone; or your password, or a sign-in at")
    assert fixed_step_up.contract_problems() == []


def test_the_other_fixed_policies_never_read_whether_the_password_part_is_possible():
    """Only this policy lets go of the password part: the compliance steps and the administrator's settings ask
    for the account's own password whatever the account is."""
    for policy in (pol.POLICY_COMPLIANCE, pol.POLICY_PASSWORD_ALWAYS):
        assert pol.resolve_fixed_requirement(policy, active_method="totp", password_possible=False)["password"] is True
    assert pol.resolve_fixed_requirement(pol.POLICY_FACTOR_WHEN_ENROLLED, active_method="totp",
                                         password_possible=True)["password"] is False


# --------------------------------------------------------------------------- the routes

class _Made(Exception):
    """Raised by a stand-in: the route went on to make what it was asked for."""


def _refusing(seen, action):
    def check(db, user, request):
        seen.append(action)
        raise HTTPException(status_code=403, detail={"second_factor_required": True, "action": action,
                                                     "reason": "step_up_required", "methods": ["password"]})

    check.action = action
    return check


@pytest.fixture
def device_route(monkeypatch):
    seen = []
    monkeypatch.setattr(api, "_page_device_step_up", _refusing(seen, DEVICE))
    monkeypatch.setattr(api, "_account_in_its_turn", lambda db, user, request: user)
    monkeypatch.setattr(api.settings, "max_devices_per_user", 0, raising=False)

    def secret():
        raise _Made()

    from app.core import security
    monkeypatch.setattr(security, "generate_device_secret", secret)

    def register(request, **person):
        return run_coroutine(api.register_device_endpoint(
            body=api.DeviceRegisterRequest(label="Work laptop"), current_user=_person(**person), db=None,
            request=request))

    return seen, register


def test_registering_a_device_from_the_page_asks_before_a_secret_is_made(device_route):
    seen, register = device_route
    with pytest.raises(HTTPException) as refused:
        register(_from_the_page())
    assert refused.value.status_code == 403
    assert refused.value.detail["second_factor_required"] is True and refused.value.detail["action"] == DEVICE
    assert seen == [DEVICE]


def test_registering_a_device_with_a_token_of_ones_own_is_not_asked(device_route):
    seen, register = device_route
    with pytest.raises(_Made):
        register(_from_a_script())
    assert seen == []


def test_a_label_the_route_refuses_is_refused_before_the_password_is_asked(device_route, monkeypatch):
    """What the request asks for is checked first: the password is asked for a request that would go through."""
    seen, _register = device_route
    with pytest.raises(HTTPException) as refused:
        run_coroutine(api.register_device_endpoint(
            body=api.DeviceRegisterRequest(label="ann"), current_user=_person(), db=None, request=_from_the_page()))
    assert refused.value.status_code == 400
    assert seen == []


@pytest.fixture
def log_token_route(monkeypatch):
    from app.core import run_admins
    from app.services import log_pull
    seen = []
    monkeypatch.setattr(api, "_page_log_token_step_up", _refusing(seen, LOG_TOKEN))
    monkeypatch.setattr(run_admins, "is_one", lambda user: False)

    def minted():
        raise _Made()

    monkeypatch.setattr(log_pull, "mint_token", minted)

    def create(request, name="siem"):
        return run_coroutine(api.create_log_token(payload={"name": name, "scope": ["web"]}, request=request,
                                                  current_user=_person(), db=SimpleNamespace()))

    return seen, create


def test_a_log_access_token_from_the_page_asks_before_one_is_made(log_token_route):
    """Mutation: the step-up left out: caught."""
    seen, create = log_token_route
    with pytest.raises(HTTPException) as refused:
        create(_from_the_page())
    assert refused.value.status_code == 403 and refused.value.detail["action"] == LOG_TOKEN
    assert seen == [LOG_TOKEN]
    with pytest.raises(HTTPException) as nameless:
        create(_from_the_page(), name="")
    assert nameless.value.status_code == 400 and seen == [LOG_TOKEN], "a request that is refused anyway asks nothing"


def test_a_log_access_token_with_a_token_of_ones_own_is_not_asked(log_token_route):
    seen, create = log_token_route
    with pytest.raises(_Made):
        create(_from_a_script())
    assert seen == []


# --------------------------------------------------------------------------- the owner is told of a device

@pytest.fixture
def owner(monkeypatch):
    """ann on a real database, with what she is told in the app and by email."""
    from _kept_db import kept_database
    from app.core import run_admins
    from app.core.models import RoleEnum, User
    told, mailed = [], []
    monkeypatch.setattr(run_admins, "is_one", lambda user: False)
    monkeypatch.setattr(api, "_session_still_stands_in_the_turn", lambda *a, **k: None)     # ann's is not stored
    monkeypatch.setattr(api, "_audit_device", lambda *a, **k: None)
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, title, body=None, target=None, **_k:
                        told.append((list(ids), title, body)) or list(ids))
    monkeypatch.setattr(api, "_fire_action_email", lambda db, key, **k: mailed.append(
        (key, k["email"], k["action_context"]["change"])))
    with kept_database() as (make, _engine):
        session = make()
        ann = User(username="ann", email="ann@example.com", password_hash="x", role=RoleEnum.USER, is_active=True,
                   is_locked=False)
        session.add(ann)
        session.commit()
        yield SimpleNamespace(db=session, ann=ann, told=told, mailed=mailed)
        session.close()


def _told_once(w, title, begins):
    ((ids, said_title, body),) = w.told
    assert (ids, said_title) == ([str(w.ann.id)], title) and body.startswith(begins), body
    assert "without your password" in body and "ask an administrator to remove it" in body
    assert w.mailed == [("sign_in_method_changed", "ann@example.com", body)], "the email says what the notice says"


def test_the_owner_is_told_of_a_device_added_to_the_account(owner):
    """From a script or the desktop app as well as from the page. Mutation: the notice left out: caught."""
    made = run_coroutine(api.register_device_endpoint(body=api.DeviceRegisterRequest(label="Work laptop"),
                                                      current_user=owner.ann, db=owner.db, request=_from_a_script()))
    _told_once(owner, "A device was added to your account", 'The device "Work laptop" was added')
    assert made["secret"] not in owner.told[0][2]


def test_the_owner_is_told_of_a_suspended_device_restored(owner):
    """Mutation: the notice left out: caught."""
    from app.core.models import Device
    device = Device(user_id=owner.ann.id, label=None, secret_hash="0" * 64, epoch=1, is_active=True, suspended=True)
    owner.db.add(device)
    owner.db.commit()
    run_coroutine(api.restore_device_endpoint(device.id, request=_from_a_script(), current_user=owner.ann,
                                              db=owner.db))
    _told_once(owner, "A suspended device of your account was restored", "A device without a name was restored")


@pytest.fixture
def credential_route(monkeypatch):
    seen = []
    monkeypatch.setattr(api, "_page_temp_credential_step_up", _refusing(seen, CREDENTIAL))
    monkeypatch.setattr(endpoint_permissions, "check_endpoint_permission", lambda *a, **k: None)
    matrix = {"password": False, "otp": False, "must_enroll": False}
    monkeypatch.setattr(api, "_sf_requirement_for", lambda db, user, action: (matrix, False))
    from app.core import deployment_profile, run_admins
    monkeypatch.setattr(deployment_profile, "temporary_credentials_offered", lambda: True)
    monkeypatch.setattr(run_admins, "is_one", lambda user: False)
    monkeypatch.setattr(api.rooms_core, "temp_credentials_refusal", lambda user: None)
    monkeypatch.setattr(api, "AuditLogger", lambda db: SimpleNamespace())

    class _Service:
        def __init__(self, db):
            pass

        def create_temporary_credential(self, *args, **kwargs):
            raise _Made()

    monkeypatch.setattr(api, "AuthService", _Service)

    def create(request, **person):
        # A database stand-in, so the matrix's own step-up (the decorator) runs as it does on a request.
        return run_coroutine(api.create_temp_credentials(payload=None, current_user=_person(**person),
                                                         db=SimpleNamespace(), request=request))

    return seen, matrix, create


def test_creating_a_temporary_credential_from_the_page_asks_before_one_is_made(credential_route):
    seen, _matrix, create = credential_route
    with pytest.raises(HTTPException) as refused:
        create(_from_the_page())
    assert refused.value.status_code == 403
    assert refused.value.detail["second_factor_required"] is True and refused.value.detail["action"] == CREDENTIAL
    assert seen == [CREDENTIAL]


def test_creating_one_with_a_token_of_ones_own_is_not_asked(credential_route):
    seen, _matrix, create = credential_route
    with pytest.raises(_Made):
        create(_from_a_script())
    assert seen == []


def test_creating_one_from_the_page_asks_once_where_the_matrix_asks(credential_route, monkeypatch):
    """With the matrix's "Mint a temporary credential" step-up on, that step-up took the request's receipt: the
    page's asks for no second one, and the credential is made."""
    seen, matrix, create = credential_route
    matrix["otp"] = True
    took = []
    monkeypatch.setattr(api, "_enforce_step_up", lambda db, user, request, action: took.append(action))
    with pytest.raises(_Made):
        create(_from_the_page())
    assert took == ["temp_credential.create"]
    assert seen == []


def test_a_temporary_credentials_session_creates_by_its_scope_and_is_not_asked(credential_route):
    seen, _matrix, create = credential_route
    with pytest.raises(_Made):
        create(_from_the_page(), _is_temp_session=True, _temp_scope=None, _temp_can_create=True, _temp_cred_id=None)
    assert seen == []


# --------------------------------------------------------------------------- what each kind of account is asked

@pytest.fixture
def accounts(db, monkeypatch):  # noqa: F811 - the fixture imported above
    """Accounts on a real database, the step-up route's surroundings stilled, and a switch for whether a provider
    the account is linked to can confirm it afresh (tests/test_sso_reauth.py holds when one can)."""
    from app.core import otp_service, password_origin, rate_limiter
    from app.core.models import RoleEnum, User
    from app.core.security import hash_password
    from app.services import sso_sign_in

    monkeypatch.setattr(otp_service, "_resolve_redis", lambda redis: None)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    monkeypatch.setattr(api, "_current_session_hash", lambda request: "session-1")
    provider = {"confirms": False}
    monkeypatch.setattr(sso_sign_in, "reauth_available", lambda db_, user: provider["confirms"])

    def make(name, *, role=RoleEnum.USER, password=True, sso_only=False):
        user = User(username=name, email=f"{name}@example.com", role=role, is_active=True, is_locked=False,
                    password_hash=hash_password(PASSWORD if password else uuid.uuid4().hex), sso_only=sso_only)
        if not password:
            password_origin.mark_nobody_knows(user)     # a hash of bytes thrown away: nobody can type it
        db.add(user)
        db.commit()
        return user

    return SimpleNamespace(db=db, make=make, provider=provider)


def _check(action, db, user, request):  # noqa: F811
    """The check the action's route makes."""
    if action == SSH_KEY:
        return api._own_ssh_key_step_up(db, user, request)
    guard = {DEVICE: api._page_device_step_up, CREDENTIAL: api._page_temp_credential_step_up,
             LOG_TOKEN: api._page_log_token_step_up}[action]
    return api._page_step_up(guard, db, user, request)


def _asked(db, user, action):  # noqa: F811
    """What the step-up asks ``user`` for: (the requirement, the methods offered). Fails when the request goes
    through unasked."""
    try:
        _check(action, db, user, _from_the_page())
    except HTTPException as refused:
        assert refused.status_code == 403 and refused.detail["action"] == action
        assert refused.detail["reason"] == "step_up_required"
        return fixed_step_up.requirement(db, user, action)[0], refused.detail["methods"]
    pytest.fail(f"{action} went through unasked")


def _holds_a_passkey(monkeypatch, *, alone=True):
    """``alone``: the key could sign the account in by itself (tests/test_a_touch_is_enough.py says when)."""
    from app.core import active_factors as af
    monkeypatch.setattr(af, "active_factors", lambda db_, user_id: af.ActiveFactors(code_method=None, passkeys=1))
    monkeypatch.setattr(api, "_a_passkey_confirms_alone", lambda db_, user: alone)


@every_action
def test_an_account_with_a_password_gives_it_and_the_receipt_is_spent_by_one_request(accounts, action):
    ann = accounts.make("ann")
    requirement, methods = _asked(accounts.db, ann, action)
    assert requirement == {"password": True, "otp": False, "must_enroll": False} and methods == ["password"]
    receipt = _step_up(accounts.db, ann, action, method="password", password=PASSWORD)["receipt"]
    with_it = _request({"X-DV-Client": "page", "X-Second-Factor": receipt}, cookies=dict(_from_the_page().cookies))
    _check(action, accounts.db, ann, with_it)                           # passes once
    with pytest.raises(HTTPException) as again:
        _check(action, accounts.db, ann, with_it)                       # and is asked again the next time
    assert again.value.status_code == 403 and again.value.detail["reason"] == "step_up_required"


@every_action
def test_a_wrong_password_earns_no_receipt(accounts, action):
    ann = accounts.make("ann")
    with pytest.raises(HTTPException) as refused:
        _step_up(accounts.db, ann, action, method="password", password="not-the-password")
    assert refused.value.status_code == 403


@every_action
def test_an_account_with_a_password_and_an_authenticator_gives_both(accounts, action):
    ann = accounts.make("ann")
    seed = _enroll_totp(accounts.db, ann)
    requirement, methods = _asked(accounts.db, ann, action)
    assert requirement == {"password": True, "otp": True, "must_enroll": False}
    assert methods == ["totp", "recovery", "password"]
    with pytest.raises(HTTPException):
        _step_up(accounts.db, ann, action, method="password", password=PASSWORD)       # the password alone
    assert _step_up(accounts.db, ann, action, method="totp", code=_totp_now(seed), password=PASSWORD)["receipt"]


@every_action
def test_an_account_with_a_password_that_signed_in_at_its_provider_gives_the_password(accounts, action):
    """The step-up means the password the account has: a provider that could confirm the account is not offered
    in its place, however the session began."""
    accounts.provider["confirms"] = True
    ann = accounts.make("ann")
    requirement, methods = _asked(accounts.db, ann, action)
    assert requirement["password"] is True and methods == ["password"]


@every_action
def test_an_account_with_a_password_and_a_passkey_gives_the_password_and_the_passkey(accounts, monkeypatch, action):
    """Or the passkey alone, where it is one that could sign the account in alone."""
    ann = accounts.make("ann")
    _holds_a_passkey(monkeypatch, alone=False)
    requirement, methods = _asked(accounts.db, ann, action)
    assert requirement == {"password": True, "otp": True, "must_enroll": False}
    assert methods == ["passkey", "password"]
    _holds_a_passkey(monkeypatch)
    requirement, methods = _asked(accounts.db, ann, action)
    if action == LOG_TOKEN:                            # an administrator's step: never the passkey alone
        assert "passkey_alone" not in requirement and methods == ["passkey", "password"]
        return
    assert requirement == {"password": True, "otp": True, "must_enroll": False, "passkey_alone": True}
    assert methods == ["passkey", "passkey_alone", "password"]


@every_action
def test_an_account_that_signs_in_only_at_its_provider_gives_a_fresh_sign_in_there(accounts, action):
    accounts.provider["confirms"] = True
    sam = accounts.make("sam", password=False, sso_only=True)
    requirement, methods = _asked(accounts.db, sam, action)
    assert requirement == {"password": True, "otp": False, "must_enroll": False}
    assert methods == ["idp_reauth", "password"]        # the page shows the provider and no password field


@every_action
def test_such_an_account_with_a_passkey_gives_the_sign_in_and_the_passkey(accounts, monkeypatch, action):
    accounts.provider["confirms"] = True
    sam = accounts.make("sam", password=False, sso_only=True)
    _holds_a_passkey(monkeypatch, alone=False)
    requirement, methods = _asked(accounts.db, sam, action)
    assert requirement == {"password": True, "otp": True, "must_enroll": False}
    assert methods == ["passkey", "idp_reauth", "password"]


@every_action
def test_an_account_no_provider_can_confirm_gives_its_passkey_alone(accounts, monkeypatch, action):
    """No password it could type and no provider that can confirm it now: the password part is not asked, since
    nobody at the account could ever meet it. What it has is asked."""
    sam = accounts.make("sam", password=False, sso_only=True)
    _holds_a_passkey(monkeypatch)
    requirement, methods = _asked(accounts.db, sam, action)
    assert requirement == {"password": False, "otp": True, "must_enroll": False}
    assert methods == ["passkey"]


@every_action
def test_an_account_with_a_passkey_and_a_password_nobody_knows_gives_the_passkey(accounts, monkeypatch, action):
    """Not held to a provider any more, its password still one nobody can type: the key is what it has."""
    kit = accounts.make("kit", password=False)
    _holds_a_passkey(monkeypatch)
    requirement, methods = _asked(accounts.db, kit, action)
    assert requirement == {"password": False, "otp": True, "must_enroll": False} and methods == ["passkey"]


@every_action
def test_such_an_account_with_an_authenticator_gives_its_code_alone(accounts, action):
    sam = accounts.make("sam", password=False, sso_only=True)
    seed = _enroll_totp(accounts.db, sam)
    requirement, methods = _asked(accounts.db, sam, action)
    assert requirement == {"password": False, "otp": True, "must_enroll": False}
    assert methods == ["totp", "recovery"]
    assert _step_up(accounts.db, sam, action, method="totp", code=_totp_now(seed))["receipt"]


def _refused(check):
    with pytest.raises(HTTPException) as refused:
        check()
    return refused.value


@every_action
def test_an_account_that_can_give_nothing_is_refused_and_told_who_can_help(accounts, action):
    """No password it could type, no provider that can confirm it, no second factor: a session alone does not make
    something that goes on signing in after it. The refusal opens no dialog (there is nothing to ask for)."""
    sam = accounts.make("sam", password=False, sso_only=True)
    refusals = [_refused(lambda: _check(action, accounts.db, sam, _from_the_page())),
                _refused(lambda: _step_up(accounts.db, sam, action, method="password", password=PASSWORD))]
    for refusal in refusals:
        assert refusal.status_code == 403
        assert refusal.detail == {"second_factor_required": True, "action": action, "reason": "enroll_required",
                                  "methods": [], "message": fixed_step_up.NOTHING_TO_CONFIRM_WITH}
    said = fixed_step_up.NOTHING_TO_CONFIRM_WITH
    assert "Ask an administrator to require a second factor of this vault's own (Settings, Security, Two-factor " in said


@every_action
def test_the_refusal_leaves_one_row_and_a_retry_storm_no_more(accounts, action, monkeypatch):
    """An administrator sees who was refused, for what and why. The counter lets one row an hour through for each
    account and action; every try is refused all the same, and so is one while nothing can count."""
    from app.core import rate_limiter
    from app.core.models import AuditLog
    counted, down = {}, []

    def count(*, identifier, limit, window, prefix, fail_open=True):
        if prefix != "step_up_not_possible":
            return True, 0, 0
        if down:
            raise rate_limiter.RateLimiterUnavailable("no counter")
        assert (limit, window, fail_open) == (1, 3600, False)
        counted[identifier] = counted.get(identifier, 0) + 1
        return counted[identifier] <= limit, 0, 0

    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", count)

    def rows():
        return accounts.db.query(AuditLog).filter(AuditLog.action == "step_up_not_possible").all()

    sam, eve = (accounts.make(name, password=False, sso_only=True) for name in ("sam", "eve"))
    for _ in range(5):
        assert _refused(lambda: _check(action, accounts.db, sam, _from_the_page())).status_code == 403
    assert _refused(lambda: _step_up(accounts.db, sam, action, method="password", password="x")).status_code == 403
    (row,) = rows()
    assert row.status == "failure" and str(row.resource_id) == str(sam.id) and row.username == "sam"
    assert row.details == {"step_up": action, "reason": "nothing_to_confirm_with"}
    _refused(lambda: _check(action, accounts.db, eve, _from_the_page()))
    assert [r.username for r in rows()] == ["sam", "eve"]           # each account has a row of its own
    down.append(True)
    ivy = accounts.make("ivy", password=False, sso_only=True)
    assert _refused(lambda: _check(action, accounts.db, ivy, _from_the_page())).status_code == 403
    assert len(rows()) == 2


def test_an_account_that_can_give_something_leaves_no_such_row(accounts):
    from app.core.models import AuditLog
    ann = accounts.make("ann")
    _asked(accounts.db, ann, CREDENTIAL)
    assert accounts.db.query(AuditLog).filter(AuditLog.action == "step_up_not_possible").count() == 0


@every_action
def test_it_is_asked_again_as_soon_as_it_has_something_to_give(accounts, action):
    sam = accounts.make("sam", password=False, sso_only=True)
    assert _refused(lambda: _check(action, accounts.db, sam, _from_the_page())).detail["reason"] == "enroll_required"
    accounts.provider["confirms"] = True                        # its provider can confirm it now
    assert _asked(accounts.db, sam, action)[1] == ["idp_reauth", "password"]
    accounts.provider["confirms"] = False
    _enroll_totp(accounts.db, sam)                              # or it holds a second factor
    assert _asked(accounts.db, sam, action)[1] == ["totp", "recovery"]


def test_the_refusal_names_a_way_out_that_works_and_none_that_does_not(accounts):
    """From its session the account can add neither a passkey nor an authenticator: both ask for the proof it lacks,
    so the sentence does not send it there. The way it names is walked in
    tests/test_sso_factor_set_up_at_sign_in.py."""
    from app.services import sign_in
    sam = accounts.make("sam", password=False, sso_only=True)
    assert api._passkey_first_proof_kind(accounts.db, sam) == ("none", [])
    refusal = _refused(lambda: api._passkey_first_proof(accounts.db, sam, _from_the_page(), None))
    assert refusal.status_code == 409 and "Ask an administrator" in refusal.detail
    assert sign_in.has_a_password_it_can_type(sam) is False     # so the authenticator's route refuses a session too
    for never in ("Add a passkey", "add a passkey", "Your account first", "account settings"):
        assert never not in fixed_step_up.NOTHING_TO_CONFIRM_WITH
    # The card it names is on the settings page.
    from pathlib import Path
    page = (Path(__file__).resolve().parents[1] / "static" / "index.html").read_text(encoding="utf-8")
    assert "<h3>Two-factor authentication (MFA)</h3>" in page and 'id="setting-mfa-mode"' in page


def test_the_page_shows_the_refusals_own_sentence():
    from pathlib import Path
    page = (Path(__file__).resolve().parents[1] / "static" / "js" / "app.js").read_text(encoding="utf-8")
    refused = page[page.index("if (sfDetail.reason === 'enroll_required') {"):]
    own = refused.index("throw new Error(sfDetail.message)")
    assert own < refused.index("throw new Error(SET_UP_TWO_FACTOR)") < refused.index("requestStepUpReceipt(")


def test_the_other_policies_refusal_is_unchanged():
    detail = fixed_step_up.must_enroll_refusal(None, None, "compliance.case.approve").detail
    assert detail == {"second_factor_required": True, "action": "compliance.case.approve",
                      "reason": "enroll_required", "methods": []}


@every_action
def test_an_administrator_is_asked_for_the_password_whatever_the_account_holds(accounts, action):
    """An administrator keeps a password of its own for its step-ups: one whose password nobody knows yet chooses
    one by the link it was sent, and is asked until then. A provider never stands in for it."""
    from app.core.models import RoleEnum
    accounts.provider["confirms"] = True
    ada = accounts.make("ada", role=RoleEnum.ADMIN, password=False)
    requirement, methods = _asked(accounts.db, ada, action)
    assert requirement["password"] is True and methods == ["password"]
