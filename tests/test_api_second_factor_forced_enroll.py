"""Forced enrollment (a required-but-unenrolled user bootstraps their factor from a pre-auth token) and
admin reset of a user's second factor.

Setting mfa_mode=required is global, so every test restores it to 'optional' in a finally. Toggling it
needs the account.second_factor step-up (an enrolled actor + a recovery-code receipt).
"""
import os
import re
import sys
from contextlib import contextmanager

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from conftest import ApiClient, BASE_URL, personal                   # noqa: E402
from _account_change_helpers import psql                              # noqa: E402
from _sf_helpers import enrolled_admin, enroll_totp, step_up_receipt, totp   # noqa: E402


def _set_mfa_mode(c, codes, mode):
    r = c.put("/settings", json={"mfa_mode": mode},
              headers={"X-Second-Factor": step_up_receipt(c, action="account.second_factor",
                                                          recovery_codes=codes)})
    r.raise_for_status()


def test_forced_enrollment_bootstraps_a_session(admin):
    ta, c, _secret, codes = enrolled_admin(admin)
    newu = admin.create_user(role="user")
    try:
        _set_mfa_mode(c, codes, "required")
        try:
            # A required-but-unenrolled user's fresh login yields enrollment_required + a pre-auth token,
            # NO session.
            fresh = ApiClient()
            r = fresh.session.post(f"{BASE_URL}/auth/login",
                                   json={"username": newu["_username"], "password": newu["_password"]})
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["access_token"] is None and body["second_factor_required"] is True
            assert body["enrollment_required"] is True
            pre = body["pre_auth_token"]
            ph = {"Authorization": f"Bearer {pre}"}

            # The pre-auth token cannot reach a normal endpoint.
            assert fresh.session.get(f"{BASE_URL}/users/me/second-factor", headers=ph).status_code == 401

            # Enroll through the pre-auth token: enroll -> confirm -> acknowledge mints the real session.
            er = fresh.session.post(f"{BASE_URL}/users/me/second-factor/totp/enroll",
                                    headers=ph, json={"current_password": newu["_password"]})
            assert er.status_code == 200, er.text
            secret = er.json()["secret"]
            cr = fresh.session.post(f"{BASE_URL}/users/me/second-factor/totp/confirm",
                                    headers=ph, json={"code": totp(secret)})
            assert cr.status_code == 200, cr.text
            ar = fresh.session.post(f"{BASE_URL}/users/me/second-factor/recovery/acknowledge", headers=ph)
            assert ar.status_code == 200, ar.text
            tok = ar.json().get("access_token")
            assert tok, ar.text
            # A sign-in of its own: its token carries a sign-in id, as every sign-in's does.
            import base64, json
            part = tok.split(".")[1]
            assert json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))).get("sign_in_id")

            # The minted session works and reports the enrollment.
            me = fresh.session.get(f"{BASE_URL}/users/me/second-factor",
                                   headers={"Authorization": f"Bearer {tok}"})
            assert me.status_code == 200 and me.json()["enrolled"] is True

            # The pre-auth token is single-use -> a second acknowledge is refused.
            assert fresh.session.post(f"{BASE_URL}/users/me/second-factor/recovery/acknowledge",
                                      headers=ph).status_code == 401
        finally:
            _set_mfa_mode(c, codes, "optional")
    finally:
        admin.delete_user(newu["id"])
        admin.delete_user(ta["id"])


def test_pre_auth_token_of_an_enrolled_user_cannot_reach_the_enroll_endpoints(temp_user, temp_user_client):
    """An already-enrolled user's login pre-auth token (enrollment_required=False) must NOT reach the
    enroll endpoints — those are only for the forced-enrollment path; the enrolled user uses /verify."""
    enroll_totp(temp_user, temp_user_client)
    fresh = ApiClient()
    body = fresh.session.post(f"{BASE_URL}/auth/login",
                              json={"username": temp_user["_username"], "password": temp_user["_password"]}).json()
    assert body["enrollment_required"] is False
    ph = {"Authorization": f"Bearer {body['pre_auth_token']}"}
    assert fresh.session.post(f"{BASE_URL}/users/me/second-factor/totp/enroll",
                              headers=ph, json={"current_password": temp_user["_password"]}).status_code == 401


def test_admin_reset_clears_enrollment_and_revokes_sessions(admin, temp_user, temp_user_client):
    enroll_totp(temp_user, temp_user_client)     # user enrolled; temp_user_client holds a live session
    # admin.user.manage defaults OFF, so the admin needs no step-up receipt here.
    r = admin.post(f"/users/{temp_user['id']}/second-factor/reset")
    assert r.status_code == 200 and r.json()["reset"] is True, r.text
    # The enrollment is gone and the user's session was revoked.
    assert temp_user_client.get("/users/me/second-factor").status_code == 401
    # The next sign-in, with the user's own password, asks them to set a factor up again, although
    # the deployment leaves the second factor optional: no session until they have.
    fresh = ApiClient()
    lr = fresh.session.post(f"{BASE_URL}/auth/login",
                            json={"username": temp_user["_username"], "password": temp_user["_password"]})
    assert lr.status_code == 200, lr.text
    body = lr.json()
    assert body.get("access_token") is None and body["enrollment_required"] is True, body
    pre = {"Authorization": f"Bearer {body['pre_auth_token']}"}
    secret = fresh.session.post(f"{BASE_URL}/users/me/second-factor/totp/enroll", headers=pre,
                                json={"current_password": temp_user["_password"]}).json()["secret"]
    confirm = fresh.session.post(f"{BASE_URL}/users/me/second-factor/totp/confirm", headers=pre,
                                 json={"code": totp(secret)})
    assert confirm.status_code == 200, confirm.text
    done = fresh.session.post(f"{BASE_URL}/users/me/second-factor/recovery/acknowledge", headers=pre)
    assert done.status_code == 200 and done.json().get("access_token"), done.text
    # Set up again: the requirement is met, and the next sign-in presents the new factor as usual.
    again = fresh.session.post(f"{BASE_URL}/auth/login",
                               json={"username": temp_user["_username"], "password": temp_user["_password"]})
    assert again.json()["enrollment_required"] is False and again.json()["methods"], again.text


@contextmanager
def _the_only_enrolled_administrator(account):
    """Every other administrator's authenticator set aside for the block (on the administration on demand the suite's
    own holds one), and put back after it."""
    others = psql("UPDATE second_factor_enrollments e SET status = 'unconfirmed' FROM users u WHERE u.id = e.user_id "
                  f"AND e.status = 'active' AND u.role = 'ADMIN' AND u.id <> '{account['id']}' RETURNING e.id")
    ids = [line for line in others.splitlines() if re.fullmatch(r"[0-9a-f-]{36}", line)]
    try:
        yield
    finally:
        if ids:
            psql("UPDATE second_factor_enrollments SET status = 'active' WHERE id IN ("
                 + ", ".join(f"'{i}'" for i in ids) + ")")


def test_admin_cannot_reset_own_factor_as_last_enrolled_admin_when_required(admin):
    ta, c, _secret, codes = enrolled_admin(admin)
    try:
        _set_mfa_mode(c, codes, "required")
        try:
            with _the_only_enrolled_administrator(ta):
                r = c.post(f"/users/{ta['id']}/second-factor/reset")
            assert r.status_code == 400 and "only enrolled administrator" in r.json()["detail"], r.text
        finally:
            _set_mfa_mode(c, codes, "optional")
        # With MFA optional that guard does not apply: the own reset succeeds (and revokes c's session), but where
        # the administration is served on demand, which has every administrator keep an authenticator.
        r = c.post(f"/users/{ta['id']}/second-factor/reset")
        if personal():
            assert r.status_code == 409, r.text
            assert c.get("/users/me/second-factor").json()["enrolled"] is True
        else:
            assert r.status_code == 200, r.text
    finally:
        admin.delete_user(ta["id"])
