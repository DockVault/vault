"""Live: every administrator's change to someone's credentials or standing tells that person, in the
app and by email.

The changes: a password set, a reset link copied or emailed, a second-factor reset, an email address
change, an SSH key added, a lock and an unlock, a deactivation and a reactivation, and a role change,
through each route that makes them. Each leaves the user an in-app notification that says what
changed, when, by whom, and what to do if it was not expected. With a mail sink (VAULT_MAILPIT_URL
and VAULT_MAILPIT_SMTP_HOST), the same arrives by email, and an email change goes to the OLD address.

test_account_change_notices.py covers the wording offline.
"""
import base64
import os
import struct

import pytest

from conftest import public_address_configured, unique
from _account_change_helpers import MAILPIT_URL, mail_sink, mail_to, psql, signed_in
from _sf_helpers import enroll_totp

pytestmark = pytest.mark.integration


def _ssh_key():
    blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + os.urandom(32)
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


def _notices(user_id):
    out = psql(f"SELECT title || '|' || coalesce(body, '') FROM notifications WHERE user_id='{user_id}' "
               "AND type='account_changed' ORDER BY created_at")
    return [line.split("|", 1) for line in out.splitlines() if line]


def _assert_told(user, title, *words):
    notices = _notices(user["id"])
    matching = [body for t, body in notices if t == title]
    assert matching, (title, notices)
    body = matching[-1]
    assert "By: admin" in body and "If you did not expect this" in body, body
    assert "UTC" not in body and "When:" not in body, body      # the notice's own time is the one shown
    for w in words:
        assert w in body, (w, body)


@pytest.fixture(scope="module")
def mail(admin):
    with mail_sink(admin) as real:
        yield real


CHANGES = {
    "password": (lambda a, u: a.patch(f"/users/{u['id']}", json={"password": "Admin-Chosen-8x!"}),
                 "Your password was changed", ["set a new password"]),
    "email (PATCH)": (lambda a, u: a.patch(f"/users/{u['id']}", json={"email": f"{u['_username']}-n@example.com"}),
                      "Your email address was changed", ["-n@example.com"]),
    "email (PUT)": (lambda a, u: a.put(f"/api/user-management/users/{u['id']}",
                                       json={"email": f"{u['_username']}-m@example.com"}),
                    "Your email address was changed", ["-m@example.com"]),
    "reset link": (lambda a, u: a.post(f"/users/{u['id']}/reset-link"),
                   "A password reset link was created for your account", []),
    "emailed reset link": (lambda a, u: a.post(f"/users/{u['id']}/send-reset-link"),
                           "A password reset link was sent to you", []),
    "second factor": (lambda a, u: a.post(f"/users/{u['id']}/second-factor/reset"),
                      "Your second factor was reset", ["with your own password"]),
    "ssh key": (lambda a, u: a.post(f"/users/{u['id']}/ssh-keys", json={"name": "desk", "public_key": _ssh_key()}),
                "An SSH key was added to your account", ['"desk"']),
    "lock (PATCH)": (lambda a, u: a.patch(f"/users/{u['id']}", json={"is_locked": True}),
                     "Your account was locked", []),
    "lock (toggle)": (lambda a, u: a.post(f"/api/user-management/users/{u['id']}/toggle-locked"),
                      "Your account was locked", []),
    "deactivate (PATCH)": (lambda a, u: a.patch(f"/users/{u['id']}", json={"is_active": False}),
                           "Your account was deactivated", []),
    "deactivate (toggle)": (lambda a, u: a.post(f"/api/user-management/users/{u['id']}/toggle-active"),
                            "Your account was deactivated", []),
    "deactivate (PUT)": (lambda a, u: a.put(f"/api/user-management/users/{u['id']}", json={"is_active": False}),
                         "Your account was deactivated", []),
    "role (PATCH)": (lambda a, u: a.patch(f"/users/{u['id']}", json={"role": "external"}),
                     "Your role was changed", ["from user to external"]),
    "role (role route)": (lambda a, u: a.patch(f"/api/user-management/users/{u['id']}/role",
                                               json={"new_role": "external"}),
                          "Your role was changed", ["from user to external"]),
    "role (PUT)": (lambda a, u: a.put(f"/api/user-management/users/{u['id']}", json={"role": "external"}),
                   "Your role was changed", ["from user to external"]),
}


@pytest.mark.parametrize("change", sorted(CHANGES))
def test_the_user_is_told_in_the_app(admin, temp_user, mail, change):
    make, title, words = CHANGES[change]
    if change == "emailed reset link" and not public_address_configured(admin):
        # No public address to build the link on: refused, nothing made, nobody told.
        r = make(admin, temp_user)
        assert r.status_code == 400 and "ALLOWED_HOSTS" in r.json()["detail"], r.text
        assert title not in [t for t, _b in _notices(temp_user["id"])]
        return
    if change == "second factor":
        enroll_totp(temp_user, signed_in(temp_user))
    r = make(admin, temp_user)
    assert r.status_code == 200, r.text
    _assert_told(temp_user, title, *words)


def test_undoing_a_lock_and_a_deactivation_is_told_too(admin, temp_user):
    uid = temp_user["id"]
    for body in ({"is_locked": True}, {"is_locked": False}, {"is_active": False}, {"is_active": True}):
        assert admin.patch(f"/users/{uid}", json=body).status_code == 200
    titles = [t for t, _b in _notices(uid)]
    assert titles == ["Your account was locked", "Your account was unlocked",
                      "Your account was deactivated", "Your account was reactivated"]


def test_saving_the_edit_form_unchanged_tells_nobody(admin, temp_user):
    for _ in range(2):
        r = admin.patch(f"/users/{temp_user['id']}", json={"email": temp_user["email"], "role": "user",
                                                           "is_active": True})
        assert r.status_code == 200, r.text
    assert _notices(temp_user["id"]) == []


def test_a_held_change_tells_the_user_too(admin, temp_user):
    from _account_change_helpers import second_admin
    with second_admin(admin, independent=True) as (_other, other_client):
        # The second administrator makes both changes; the first, who changed nothing and is independent
        # of it, may approve the second, so it waits rather than being refused.
        assert other_client.post(f"/users/{temp_user['id']}/reset-link").status_code == 200
        assert other_client.patch(f"/users/{temp_user['id']}",
                                  json={"password": "Admin-Chosen-8x!"}).status_code == 202
    out = psql(f"SELECT title FROM notifications WHERE user_id='{temp_user['id']}' AND type='credential_change_held'")
    assert out == "A change to your account is waiting for approval"


needs_mailpit = pytest.mark.skipif(not MAILPIT_URL, reason="no Mailpit sink to read the email from")


@needs_mailpit
def test_the_user_is_told_by_email(admin, mail):
    address = f"{unique('told')}@example.com"
    user = admin.create_user(email=address)
    try:
        assert admin.patch(f"/users/{user['id']}", json={"password": "Admin-Chosen-8x!"}).status_code == 200
        message = mail_to(address, subject_contains="A change to your")
        assert message, "no email about the change reached the user"
        assert "set a new password" in message["text"] and "By: admin" in message["text"]
        assert "If you did not expect this" in message["text"]
    finally:
        admin.delete_user(user["id"])


@needs_mailpit
def test_a_new_password_of_ones_own_is_told_by_email_too(admin, mail):
    """An account that keeps nothing else hears of it as well, and a save that changes the address with it writes to
    the address there was: whoever took the account over would otherwise be the only one told. A vault that can send
    mail asks for a code sent to the new address; an administrator may have switched that off, and then the two go in
    one save."""
    from conftest import ApiClient, BASE_URL
    old, new = f"{unique('mine')}@example.com", f"{unique('theirs')}@example.com"
    asked = {"email_change_requires_verification": admin.get("/settings").json()["email_change_requires_verification"]}
    switched = admin.put("/settings", json={"email_change_requires_verification": False})
    assert switched.status_code == 200, switched.text
    user = admin.create_user(email=old)
    try:
        link = admin.post(f"/users/{user['id']}/reset-link").json()["reset_link"]
        password = "Chosen-By-Its-Owner-7k!"
        r = ApiClient(BASE_URL).post(f"/reset/{link.split('?reset=', 1)[1]}", json={"new_password": password})
        assert r.status_code == 200, r.text
        message = mail_to(old, subject_contains="how you sign in")
        assert message and "Your password was reset. If you did not reset it, tell" in message["text"], message
        user["_password"] = password
        r = signed_in(user).patch("/users/me", json={"current_password": password, "new_password": password + "2",
                                                     "email": new})
        assert r.status_code == 200, r.text
        message = mail_to(old, subject_contains="how you sign in", text_contains="Your password was changed")
        assert message and "If you did not change it, tell" in message["text"], message
        assert mail_to(new, subject_contains="how you sign in", timeout=3) is None
        assert mail_to(old, subject_contains="how you sign in", text_contains="was changed from this one to")
        assert [title for title, _ in _notices(user["id"])][-3:] == [
            "Your password was reset", "Your email address was changed", "Your password was changed"]
    finally:
        admin.delete_user(user["id"])
        admin.put("/settings", json=asked)


@needs_mailpit
def test_an_email_change_is_told_to_the_old_address_only(admin, mail):
    old, new = f"{unique('old')}@example.com", f"{unique('new')}@example.com"
    user = admin.create_user(email=old)
    try:
        assert admin.patch(f"/users/{user['id']}", json={"email": new}).status_code == 200
        message = mail_to(old, subject_contains="A change to your")
        # The old mailbox may be someone else's now: it is told the new address masked.
        assert message and f"from {old} to {new[0]}***@example.com" in message["text"], message
        assert new not in message["text"], message
        assert mail_to(new, subject_contains="A change to your", timeout=3) is None
    finally:
        admin.delete_user(user["id"])


@needs_mailpit
def test_the_email_still_goes_out_with_its_template_reset_to_the_built_in_one(admin, mail):
    # "Built-in default" leaves the action with no template bound. A system action then sends its
    # built-in body; this one used to send nothing at all until a restart bound it again.
    key = "account_changed_by_admin"
    before = {a["key"]: a for a in admin.get("/email/actions").json()["actions"]}[key]
    bound = (before.get("template") or {}).get("id") or before.get("template_id")
    r = admin.put(f"/email/actions/{key}", json={"template_id": None})
    assert r.status_code == 200, r.text
    old, new = f"{unique('builtin-old')}@example.com", f"{unique('builtin-new')}@example.com"
    user = admin.create_user(email=old)
    try:
        assert admin.patch(f"/users/{user['id']}", json={"email": new}).status_code == 200
        message = mail_to(old, subject_contains="A change to your")
        assert message, "no email reached the old address with the template reset to the built-in one"
        assert f"from {old} to" in message["text"], message
    finally:
        admin.delete_user(user["id"])
        if bound:
            admin.put(f"/email/actions/{key}", json={"template_id": bound})
