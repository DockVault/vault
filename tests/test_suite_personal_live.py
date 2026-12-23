"""Live: the suite on a deployment whose people are invited from the host and whose administration is started on
demand. Making a person who administers nothing, and that person's requests of the administration's routes, make no
sign-in there: none is refused, so none counts against the address every sign-in of the suite comes from
(conftest.ApiClient.administration). test_suite_deployment_kind.py pins the same offline.

The administration asks every sign-in for the password and a code from an authenticator app: the suite's client
signs in there with one it holds, or sets one up at the held sign-in, which the account then keeps
(test_authenticator_change_live.py: the app has it keep it)."""
import pytest

from conftest import ApiClient, PersonalAdminClient, personal
from _account_change_helpers import psql
from _chat_settings_live import put_chat_setting

pytestmark = pytest.mark.integration


def _refused_sign_ins():
    return int(psql("SELECT count(*) FROM audit_logs WHERE action = 'login_failure'"))


def test_a_person_who_administers_nothing_is_made_and_used_with_no_refused_sign_in(admin):
    if not personal():
        pytest.skip("where one address serves both, no sign-in is made at an administration of its own "
                    "(this runs with DEPLOYMENT_PROFILE=personal)")
    before = _refused_sign_ins()
    person = admin.create_user(role="user")
    try:
        client = ApiClient()
        client.login(person["_username"], person["_password"])
        assert client.get("/users").status_code == 404          # a route of the administration, asked here
        assert client.administration() is None
        assert _refused_sign_ins() == before
    finally:
        admin.delete_user(person["id"])


def _held_answer(side, username, password):
    """The administration's answer to ``username`` and ``password`` alone, sent from a client of its own address."""
    bare = side.clone_anonymous()
    r = bare.session.post(f"{bare.base_url}/auth/login", json={"username": username, "password": password}, timeout=15)
    assert r.status_code == 200, r.text[:300]
    return r.json()


def test_the_administration_signs_in_with_a_code(admin):
    if not personal():
        pytest.skip("where one address serves both, no sign-in is made at an administration of its own "
                    "(this runs with DEPLOYMENT_PROFILE=personal)")
    manager = admin.create_user(role="admin")
    try:
        client = PersonalAdminClient()
        client.login(manager["_username"], manager["_password"])
        side = client.administration()
        assert side is not None, "an administrator who holds no authenticator sets one up there and is signed in"
        # The set-up's own sign-in, or a later one with a recovery code of it: never the password alone.
        assert {"totp", "recovery"} & set(side._token_claims().get("amr") or []), side._token_claims()
        assert client.get("/users").status_code == 200, "a route of the administration answers it there"
        # The account keeps it: the password alone is held for its code at both addresses, with no token, and the
        # suite gives one at the next sign-in.
        for at in (side, ApiClient()):
            held = _held_answer(at, manager["_username"], manager["_password"])
            assert held.get("access_token") is None and held.get("second_factor_required") is True, held
            assert not held.get("enrollment_required"), held
        again = ApiClient()
        assert again.login(manager["_username"], manager["_password"]).get("access_token")
        assert "recovery" in (again._token_claims().get("amr") or []), again._token_claims()
    finally:
        admin.delete_user(manager["id"])


def test_calls_and_rooms_are_off_and_an_administrator_cannot_turn_them_on(admin):
    """What the tests of calls and rooms skip for on such a deployment (conftest.CALLS_AND_ROOMS_PINNED)."""
    if not personal():
        pytest.skip("elsewhere an administrator turns calls and rooms on and off (this runs with "
                    "DEPLOYMENT_PROFILE=personal)")
    for key in ("chat_calls_enabled", "chat_group_calls_enabled", "rooms_enabled"):
        refused = put_chat_setting(admin, key, True)
        if refused.status_code == 200:          # not left on for the tests after this one
            put_chat_setting(admin, key, False)
        assert refused.status_code == 400 and "locked" in refused.text, (key, refused.status_code, refused.text)
    person = admin.create_user(role="user")
    try:
        client = ApiClient()
        client.login(person["_username"], person["_password"])
        assert client.get("/chat/calls/config").json().get("available") is False
        assert client.post("/rooms", json={"name": "A room"}).status_code in (403, 404)
    finally:
        admin.delete_user(person["id"])
