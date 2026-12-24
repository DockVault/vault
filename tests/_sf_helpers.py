"""Shared second-factor test helpers.

Note the TOTP replay rule: a 30-second code can be spent only once, so a test that needs MORE than one
step-up in the same window must use recovery codes (single-use, ten available) -- `step_up_receipt` does.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core import second_factor as sf   # noqa: E402


def totp(secret, step_offset=0):
    return sf._totp_at_step(secret, sf.current_totp_step() + step_offset)


def enroll_totp(user, client):
    """Enroll `client` (logged in as `user`) in TOTP. Returns (secret, recovery_codes[list]). An account that set one
    up at its sign-in to the administration holds that one, and the test takes it over
    (conftest.take_over_the_authenticator)."""
    from conftest import take_over_the_authenticator
    held = take_over_the_authenticator(user["_username"])
    if held is not None and client.get("/users/me/second-factor").json().get("enrolled"):
        client.second_factor_held(user["_username"], user["_password"], held[1])
        return held
    secret = client.post("/users/me/second-factor/totp/enroll",
                         json={"current_password": user["_password"]}).json()["secret"]
    codes = client.post("/users/me/second-factor/totp/confirm",
                        json={"code": totp(secret)}).json()["recovery_codes"]
    client.post("/users/me/second-factor/recovery/acknowledge").raise_for_status()
    client.second_factor_held(user["_username"], user["_password"], codes)
    return secret, codes


def confirm_with_the_password(page, username, password):
    """Answer the page's confirmation dialog with ``password``, and with a code beside it where the suite set an
    authenticator up for ``username`` (conftest.authenticator_of_the_suites): the dialog then asks for both."""
    from conftest import authenticator_of_the_suites, forget_earlier_step_ups
    page.locator("#stepup-modal.active").wait_for(state="visible", timeout=10000)
    forget_earlier_step_ups()
    held = authenticator_of_the_suites(username)
    if held is not None:
        if len(held[1]) <= 2:                       # the suite's own codes, replaced before they run out
            from conftest import new_codes_from_the_host
            held[1][:] = new_codes_from_the_host(username)
        page.locator("#stepup-modal").get_by_role("button", name="Use a recovery code instead").click()
        page.fill("#stepup-code-input", held[1].pop(0))
    page.fill("#stepup-password-input", password)
    page.locator("#stepup-modal-body .btn-primary").click()


def confirm_a_credential_made_in_the_page(page, username, password):
    """Creating a temporary credential in the web app asks for the password again, since the page's session is in
    the browser's cookie: answer the dialog as ``confirm_with_the_password`` does, and wait until it has gone."""
    confirm_with_the_password(page, username, password)
    page.locator("#stepup-modal.active").wait_for(state="detached", timeout=15000)


def enrolled_admin(admin):
    """A throwaway role=admin account, logged in and TOTP-enrolled. Returns (user, client, secret, codes).
    Creating it is deliberately NOT gated (admin.* default require_otp off, model B). Deleted again when signing
    it in or enrolling it fails: the caller deletes it only once it has it."""
    ta = admin.create_user(role="admin")
    try:
        c = admin.clone_anonymous()
        c.login(ta["_username"], ta["_password"])
        secret, codes = enroll_totp(ta, c)
    except BaseException:
        admin.delete_user(ta["id"])
        raise
    return ta, c, secret, codes


def step_up_receipt(client, *, action, recovery_codes, password=None):
    """Mint a step-up receipt using a FRESH recovery code (single-use), so repeated step-ups in one test
    don't collide on the one-TOTP-per-30s-window rule. ``password``: for a step-up that asks for the password
    as well as the second factor."""
    code = recovery_codes.pop(0)
    body = {"action": action, "method": "recovery", "code": code}
    if password is not None:
        body["password"] = password
    r = client.post("/auth/second-factor/step-up", json=body)
    r.raise_for_status()
    return r.json()["receipt"]


def set_action_require_otp(admin, action, value):
    """Turn an action's require_otp on/off for test setup, satisfying the account.second_factor gate on the
    matrix via a throwaway enrolled admin. Self-cleaning (the throwaway admin is deleted)."""
    ta, c, _secret, codes = enrolled_admin(admin)
    try:
        r = c.put(f"/second-factor/actions/{action}", json={"require_otp": value},
                  headers={"X-Second-Factor": step_up_receipt(c, action="account.second_factor",
                                                              recovery_codes=codes)})
        r.raise_for_status()
    finally:
        admin.delete_user(ta["id"])


SESSION_LIMITS_ACTION = "admin.session_limits.write"


def a_different_code_lifetime(client):
    """(the mfa_email_code_ttl_minutes in force, another valid value). A save is a change of the second-factor
    policy only when its value differs from the one in force, so a test that needs a change asks what is stored
    first: a fixed value is a change on a fresh stack and none on the next run."""
    stored = client.get("/settings").json().get("mfa_email_code_ttl_minutes") or 5
    return stored, (7 if stored != 7 else 8)


def put_settings_allowing_longer_sessions(client, password, body):
    """PUT /settings, confirming with the password only when the save lets a sign-in last longer (the server
    refuses it with step_up_required otherwise). For restoring settings a test changed."""
    r = client.put("/settings", json=body)
    if r.status_code == 403 and "step_up_required" in r.text:
        r = put_settings_with_password(client, password, body)
    return r


def put_settings_with_password(client, password, body):
    """PUT /settings with a fresh password step-up for letting a sign-in last longer (a longer session timeout
    or "Stay signed in" limit needs one; a receipt is spent by the save that carries it, even when the save is
    refused for its values).

    A step-up is limited to ten an account in five minutes. A run of tests that all confirm as the one
    administrator reaches that, so when the limit answers, the save is made by a short-lived second
    administrator confirming with its own password: the same rule, proven the same way."""
    r = client.post("/auth/second-factor/step-up",
                    json={"action": SESSION_LIMITS_ACTION, "method": "password", "code": password})
    if r.status_code == 429:
        return _put_settings_as_a_second_administrator(client, body)
    r.raise_for_status()
    return client.put("/settings", json=body, headers={"X-Second-Factor": r.json()["receipt"]})


def _put_settings_as_a_second_administrator(client, body):
    other = client.create_user(role="admin")
    done = False
    try:
        second = client.clone_anonymous()
        second.login(other["_username"], other["_password"])
        r = second.post("/auth/second-factor/step-up",
                        json={"action": SESSION_LIMITS_ACTION, "method": "password", "code": other["_password"]})
        r.raise_for_status()
        answer = second.put("/settings", json=body, headers={"X-Second-Factor": r.json()["receipt"]})
        done = True
        return answer
    finally:
        gone = client.delete_user(other["id"])
        # Checked only when nothing else went wrong, so the first failure is the one reported.
        if done:
            assert gone.status_code in (200, 204), f"the second administrator was not removed: {gone.text}"
