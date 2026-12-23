"""Live: an account's authenticator app is changed for another, and an administrator whose sign-in to the
administration always asks for its code cannot turn it off.

The same steps are tested offline, one condition at a time, in test_authenticator_change.py."""
import threading
import time

import pytest
import requests

from conftest import ADMIN_SURFACE_URL, ApiClient, BASE_URL, PersonalAdminClient, personal
from _account_change_helpers import psql
from _sf_helpers import enroll_totp, sf, step_up_receipt, totp

pytestmark = pytest.mark.integration

CHANGE = "/users/me/second-factor/totp/change"
ACTION = "account.authenticator.change"
KEPT = ("Your account signs in to the administration, which always asks for a code from your authenticator app, so "
        "it cannot be turned off. You can change it for another one.")


@pytest.fixture(params=["user", "admin"])
def enrolled(admin, request):
    """(the account, its client at the web address, the app's seed, its recovery codes)."""
    made = admin.create_user(role=request.param)
    try:
        client = admin.clone_anonymous()
        client.login(made["_username"], made["_password"])
        secret, codes = enroll_totp(made, client)
        yield made, client, secret, codes
    finally:
        admin.delete_user(made["id"])


def _receipt(client, account, codes):
    r = client.session.post(f"{client.base_url}/auth/second-factor/step-up", timeout=30, json={
        "action": ACTION, "method": "recovery", "code": codes.pop(0), "password": account["_password"]})
    assert r.status_code == 200, r.text
    return {"X-Second-Factor": r.json()["receipt"]}


def _sign_in(account, method, code):
    """The status of a sign-in at the web address with the password and then ``code``."""
    held = requests.post(f"{BASE_URL}/auth/login", timeout=15, json={"username": account["_username"],
                                                                     "password": account["_password"]})
    assert held.status_code == 200 and held.json().get("second_factor_required"), held.text[:300]
    return requests.post(f"{BASE_URL}/auth/second-factor/verify", timeout=15, json={"method": method, "code": code},
                         headers={"Authorization": f"Bearer {held.json()['pre_auth_token']}"}).status_code


def _change(client, account, codes):
    r = client.session.post(f"{client.base_url}{CHANGE}", json={}, timeout=15,
                            headers=_receipt(client, account, codes))
    assert r.status_code == 200, r.text
    return r.json()


def _confirm(client, change, code):
    return client.session.post(f"{client.base_url}{CHANGE}/confirm", json={"change": change, "code": code}, timeout=15)


def test_the_new_app_takes_the_olds_place_once_a_code_of_it_is_confirmed(enrolled):
    account, client, old, codes = enrolled
    other = ApiClient()
    held = requests.post(f"{BASE_URL}/auth/login", timeout=15, json={"username": account["_username"],
                                                                     "password": account["_password"]}).json()
    done = requests.post(f"{BASE_URL}/auth/second-factor/verify", timeout=15,
                         json={"method": "recovery", "code": codes.pop(0)},
                         headers={"Authorization": f"Bearer {held['pre_auth_token']}"})
    other.session.headers["Authorization"] = f"Bearer {done.json()['access_token']}"
    assert other.session.get(f"{BASE_URL}/users/me", timeout=15).status_code == 200

    asked = client.session.post(f"{BASE_URL}{CHANGE}", json={}, timeout=15)
    assert asked.status_code == 403 and asked.json()["detail"]["action"] == ACTION, asked.text
    for half in ({"method": "password", "code": account["_password"]},
                 {"method": "recovery", "code": codes.pop(0)}):
        r = client.session.post(f"{BASE_URL}/auth/second-factor/step-up", json={"action": ACTION, **half}, timeout=15)
        assert r.status_code == 403, "the password and the account's factor, both"
    begun = _change(client, account, codes)
    new = begun["secret"]
    assert new != old
    # Begun and not confirmed, or confirmed with a wrong code or the old app's: the account is on the old one.
    for wrong in ("000000", totp(old)):
        assert _confirm(client, begun["change"], wrong).status_code == 400
    assert _sign_in(account, "totp", totp(new)) == 401
    used = sf.current_totp_step() + 1               # the app's next code: the one now may have set it up
    assert _sign_in(account, "totp", sf._totp_at_step(old, used)) == 200

    r = _confirm(client, begun["change"], totp(new, -1))
    assert r.status_code == 200, r.text
    assert _sign_in(account, "totp", totp(new)) == 200
    while sf.current_totp_step() < used:            # a code of the old app no sign-in has taken yet
        time.sleep(1)
    assert _sign_in(account, "totp", totp(old, 1)) == 401, "the old app's codes are no longer taken"
    assert _sign_in(account, "recovery", codes.pop(0)) == 200, "the recovery codes stay as they were"
    assert client.session.get(f"{BASE_URL}/users/me", timeout=15).status_code == 200
    assert other.session.get(f"{BASE_URL}/users/me", timeout=15).status_code == 401, "its other sign-ins are ended"
    assert int(psql("SELECT count(*) FROM audit_logs WHERE action = 'second_factor_changed' AND status = 'success' "
                    f"AND user_id = '{account['id']}'")) == 1


def test_of_two_changes_confirmed_at_once_one_is_made(enrolled):
    account, client, old, codes = enrolled
    first, second = (_change(client, account, codes) for _ in range(2))
    assert first["secret"] != second["secret"]
    answers = {}
    ready = threading.Barrier(2)

    def send(begun):
        ready.wait(timeout=10)
        answers[begun["secret"]] = _confirm(client, begun["change"], totp(begun["secret"], -1)).status_code
    threads = [threading.Thread(target=send, args=(begun,)) for begun in (first, second)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert sorted(answers.values()) == [200, 409], answers
    made = next(secret for secret, status in answers.items() if status == 200)
    lost = next(secret for secret, status in answers.items() if status == 409)
    assert _sign_in(account, "totp", totp(lost)) == 401
    assert _sign_in(account, "totp", totp(old, 1)) == 401
    assert _sign_in(account, "totp", totp(made)) == 200
    assert int(psql(f"SELECT count(*) FROM second_factor_enrollments WHERE user_id = '{account['id']}'")) == 1


def test_an_administrator_who_signs_in_to_the_administration_there_cannot_turn_the_app_off(admin):
    """At either address: the administration would set up whichever app the next to type the password brings."""
    if not personal():
        pytest.skip("an administration that is always served asks for a code only where its settings say so (this runs "
                    "with DEPLOYMENT_PROFILE=personal)")
    made = admin.create_user(role="admin")
    try:
        client = PersonalAdminClient()
        client.login(made["_username"], made["_password"])
        assert client.administration() is not None
        secret, codes = enroll_totp(made, client)
        side = client.administration()
        for at in (client, side):
            state = at.session.get(f"{at.base_url}/users/me/second-factor", timeout=15).json()
            assert state["enrolled"] is True and state["stays_because"] == KEPT, state
            refused = at.session.delete(f"{at.base_url}/users/me/second-factor", timeout=15, headers={
                "X-Second-Factor": step_up_receipt(_At(at), action="account.second_factor", recovery_codes=codes)})
            assert (refused.status_code, refused.json()["detail"]) == (409, KEPT), refused.text
        held = requests.post(f"{ADMIN_SURFACE_URL}/auth/login", timeout=15, json={
            "username": made["_username"], "password": made["_password"]}).json()
        assert held.get("access_token") is None and not held.get("enrollment_required"), held
        # It is changed there all the same.
        begun = _change(side, made, codes)
        assert _confirm(side, begun["change"], totp(begun["secret"], -1)).status_code == 200
        assert _sign_in(made, "totp", totp(secret, 1)) == 401
        assert _sign_in(made, "totp", totp(begun["secret"])) == 200
    finally:
        admin.delete_user(made["id"])


class _At:
    """Requests sent at one client's own address, whichever address the suite would choose for them."""

    def __init__(self, client):
        self.client = client

    def post(self, path, **kw):
        return self.client.session.post(f"{self.client.base_url}{path}", timeout=15, **kw)


def test_where_the_administration_is_always_served_an_administrator_may_turn_it_off(admin):
    if personal():
        pytest.skip("there it is refused: the test above")
    made = admin.create_user(role="admin")
    try:
        client = admin.clone_anonymous()
        client.login(made["_username"], made["_password"])
        _secret, codes = enroll_totp(made, client)
        assert client.get("/users/me/second-factor").json().get("stays_because") is None
        r = client.delete("/users/me/second-factor", headers={
            "X-Second-Factor": step_up_receipt(client, action="account.second_factor", recovery_codes=codes)})
        assert r.status_code == 200, r.text
    finally:
        admin.delete_user(made["id"])
