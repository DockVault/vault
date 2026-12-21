"""From the web app's page, registering a device and creating a temporary credential ask for the password again.
Offline.

The page's session is in a cookie no script can read, so a script that runs on the page cannot take the session away
with it. A device's secret and a temporary credential sign in on their own, from anywhere, after the page has signed
out: a script that could make one would have something to take away after all. So a request the cookie authenticates
gives the password again (and any second factor the account has enrolled) before either is made:

- POST /devices, before a secret is generated;
- POST /auth/temp-credentials, before the credential is created; where the step-up matrix already asked this person
  for a second factor for the same request, nothing more is asked.

A client that signed in itself and sends its token in an Authorization header is not asked: it holds what signs in
already. A temporary credential's session is not asked either: it cannot give the account's password, and its own
scope decides whether it may make another.

tests/test_fixed_step_up.py holds what a fixed step-up asks for and how its receipt is checked."""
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

pytestmark = pytest.mark.unit

DEVICE = "account.device.register_from_page"
CREDENTIAL = "account.temp_credential.create_from_page"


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
                                           (CREDENTIAL, "_page_temp_credential_step_up")])
def test_each_is_a_fixed_step_up_that_asks_for_the_password_every_time(action, guard):
    """No toggle of the matrix switches either off, and a route guards each (the boot contract's check)."""
    assert acts.fixed_policy(action) == pol.POLICY_PASSWORD_ALWAYS
    assert action not in acts.ACTION_KEYS
    assert action in fixed_step_up.GUARDED
    assert getattr(api, guard).action == action
    assert {acts.PAGE_DEVICE_REGISTER, acts.PAGE_TEMP_CREDENTIAL} == {DEVICE, CREDENTIAL}


@pytest.mark.parametrize("enrolled, wants", [(None, {"password": True, "otp": False, "must_enroll": False}),
                                             ("totp", {"password": True, "otp": True, "must_enroll": False})])
def test_each_asks_for_the_second_factor_only_of_an_account_that_has_one(enrolled, wants):
    for action in (DEVICE, CREDENTIAL):
        assert pol.resolve_fixed_requirement(acts.fixed_policy(action), active_method=enrolled) == wants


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
