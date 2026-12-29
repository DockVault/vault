"""Live: a password someone else set is recorded, taken back when its account is made an administrator,
and keeps an administrator from approving held changes until 14 days after they set their own.

A user who manages users makes a reset link for U and sets U's password with it; an administrator
promotes U: the password stops working, U's session ends, a reset link reaches U's own inbox (with a
mail sink), and U sets their own. Without email the promoting administrator gets the link to hand over.
Each promotion route does it, and so it is for a password of U's own that took such a one's place lately. An
administrator whose password another administrator chose may not approve a held change until 14 days after they changed
it. At start, accounts from before the columns are marked from the audit log. test_password_origin.py covers the rules
offline.
"""
import re
import subprocess
import time

import pytest
import requests

from conftest import ApiClient, BASE_URL, chosen_by_its_maker, personal
from _account_change_helpers import (API, MAILPIT_URL, mail_sink, mail_to, make_independent, psql, second_admin,
                                     signed_in)

pytestmark = pytest.mark.integration

CHOSEN = "Delegate-Chosen-Pw0rd!7"
OWN = "My-Own-Pass-Pw0rd!8"


def _signs_in(username, password):
    r = requests.post(f"{BASE_URL}/auth/login", json={"username": username, "password": password}, timeout=20)
    return r.status_code == 200


def _mark(user_id):
    """(who set the password, whether it is still theirs), as the database holds it. Once the person sets their own,
    who set the one before stays on record: they could have signed in as them (app/core/password_origin.py)."""
    by, other = psql(f"SELECT coalesce(password_set_by::text, '-'), password_set_by_other_at IS NOT NULL "
                     f"FROM users WHERE id = '{user_id}'").split("|")
    return (None if by == "-" else by), other == "t"


def _set_own_password(user):
    """The person changes their password themselves, so it is their own; returns a client signed in with it."""
    client = signed_in(user)
    r = client.patch("/users/me", json={"current_password": user["_password"], "new_password": OWN})
    assert r.status_code == 200, r.text
    user["_password"] = OWN
    return signed_in(user)


@pytest.fixture
def delegate(admin):
    """A user holding the permission to manage users, signed in."""
    account = admin.create_user(role="user")
    r = admin.post(f"/permissions/users/{account['id']}/grant", json={"endpoint_group": "USER_MANAGE"})
    assert r.status_code == 200, r.text
    try:
        yield account, signed_in(account)
    finally:
        admin.delete_user(account["id"])


@pytest.fixture
def uma(admin):
    account = admin.create_user(role="user")
    try:
        yield account
    finally:
        admin.delete_user(account["id"])


def _delegate_sets_the_password(delegate_client, user):
    r = delegate_client.post(f"/users/{user['id']}/reset-link")
    assert r.status_code == 200, r.text
    token = r.json()["reset_link"].split("?reset=")[1]
    assert requests.post(f"{BASE_URL}/reset/{token}", json={"new_password": CHOSEN}, timeout=20).status_code == 200
    user["_password"] = CHOSEN


def _reset_link_in_mail(address):
    deadline = time.time() + 20
    while time.time() < deadline:
        found = requests.get(f"{MAILPIT_URL}/api/v1/search", params={"query": f"to:{address}"},
                             timeout=10).json()["messages"]
        for m in found:
            if "Reset your password" in (m.get("Subject") or ""):
                html = requests.get(f"{MAILPIT_URL}/api/v1/message/{m['ID']}", timeout=10).json()["HTML"]
                return html
        time.sleep(0.5)
    return None


def test_a_password_a_delegate_set_is_taken_back_when_its_account_is_made_an_administrator(admin, delegate, uma):
    d_account, d_client = delegate
    # Invited from the host, the person chose it. An administrator's choice there is a recorded change, after
    # which the delegate's change below would need two administrators.
    admins_id = psql("SELECT id FROM users WHERE username = 'admin'")
    if personal():
        set_the_first = None
        assert _mark(uma["id"]) == (None, False)
    else:
        set_the_first = admins_id
        assert _mark(uma["id"]) == (admins_id, True), "created by an administrator with a password"
    _set_own_password(uma)
    assert _mark(uma["id"]) == (set_the_first, False), "her own; who set the one before stays on record"
    _delegate_sets_the_password(d_client, uma)
    assert _mark(uma["id"]) == (d_account["id"], True)
    u_client = signed_in(uma)
    assert u_client.get("/users/me").status_code == 200

    with mail_sink(admin) as real:
        r = admin.patch(f"/users/{uma['id']}", json={"role": "admin"})
        assert r.status_code == 200, r.text
        taken = r.json()["promotion_password_reset"]
        assert not _signs_in(uma["_username"], CHOSEN), "the password the delegate chose no longer works"
        assert u_client.get("/users/me").status_code == 401, "the session ended"
        row = psql("SELECT details::json ->> 'password_set_by' FROM audit_logs WHERE action = "
                   f"'password_reset_at_promotion' AND resource_id = '{uma['id']}'")
        assert row == d_account["_username"]
        assert _mark(uma["id"]) == (d_account["id"], True), "marked until they set their own"
        if real:
            assert taken == {"emailed": True, "reset_link": None, "expires_in_minutes": None, "why": "set_by_other",
                             "says": f"{d_account['_username']} had set {uma['_username']}'s password, so it no "
                                     "longer works. A link to choose a new one was emailed to them."}
            html = _reset_link_in_mail(uma["email"])
            assert html is not None, "no email"
            assert "You were made an administrator" in html
            token = re.search(r"\?reset=([A-Za-z0-9_\-]+)", html).group(1)
        else:
            assert taken["emailed"] is False, taken
            token = taken["reset_link"].split("?reset=")[1]
    assert requests.post(f"{BASE_URL}/reset/{token}", json={"new_password": OWN}, timeout=20).status_code == 200
    assert _signs_in(uma["_username"], OWN)
    # Through the link in her mail it is her own (who set the one before stays on record); through the link the
    # administrator was handed, the administrator set it.
    assert _mark(uma["id"]) == ((d_account["id"], False) if real else (admins_id, True))


def test_no_link_goes_to_an_address_changed_while_somebody_else_knew_the_password(admin, uma):
    """The earlier address is told of the change; the administrator is handed the link, and gets it again until it is
    used. "Forgot password" answers as it answers everybody and sends nothing."""
    chosen_by_its_maker(admin, uma)
    held = admin.get("/settings").json()["password_reset_enabled"]
    first, moved = uma["email"], f"moved-{uma['_username']}@example.com"
    r = signed_in(uma).patch("/users/me", json={"email": moved, "current_password": uma["_password"]})
    assert r.status_code == 200, r.text
    with mail_sink(admin) as real:
        admin.put("/settings", json={"password_reset_enabled": True})
        asked = [requests.post(f"{BASE_URL}/auth/forgot-password", json={"identifier": who}, timeout=20)
                 for who in (uma["_username"], "nobody-" + uma["_username"])]
        admin.put("/settings", json={"password_reset_enabled": held})
        assert asked[0].status_code == asked[1].status_code == 202 and asked[0].json() == asked[1].json()
        asked = admin.get(f"/users/{uma['id']}/promotion").json()
        assert asked["address"].count(moved) == 1 and asked["new_password"] == "needed", asked
        assert admin.post(f"/users/{uma['id']}/send-reset-link").status_code == 409
        r = admin.patch(f"/users/{uma['id']}", json={"role": "admin"})
        assert r.status_code == 200, r.text
        taken = r.json()["promotion_password_reset"]
        assert taken["emailed"] is False and taken["reset_link"], taken
        again = admin.post(f"/users/{uma['id']}/promotion/link")
        assert again.status_code == 200 and again.json()["reset_link"] != taken["reset_link"], again.text
        if real:
            assert mail_to(first, "A change to your", timeout=20, text_contains="signed out everywhere")
            assert mail_to(moved, "A change to your", text_contains="role"), "that they are an administrator, and"
            assert mail_to(moved, "Reset your password", timeout=3) is None, "no link"
            assert mail_to(moved, "A change to your", timeout=1, text_contains="signed out everywhere") is None
    token = again.json()["reset_link"].split("?reset=")[1]
    assert requests.post(f"{BASE_URL}/reset/{token}", json={"new_password": OWN}, timeout=20).status_code == 200
    assert admin.post(f"/users/{uma['id']}/promotion/link").status_code == 409
    assert _signs_in(uma["_username"], OWN)


def test_the_earlier_address_is_told_when_the_account_moves_its_own(admin, uma):
    first, moved = uma["email"], f"moved-{uma['_username']}@example.com"
    client = _set_own_password(uma)
    before = admin.get("/settings").json()["email_change_requires_verification"]
    with mail_sink(admin) as real:
        admin.put("/settings", json={"email_change_requires_verification": False})
        try:
            r = client.patch("/users/me", json={"email": moved, "current_password": OWN})
        finally:
            admin.put("/settings", json={"email_change_requires_verification": before})
        assert r.status_code == 200, r.text
        told = psql(f"SELECT body FROM notifications WHERE user_id = '{uma['id']}' ORDER BY created_at DESC LIMIT 1")
        assert first in told and moved in told, told
        if real:
            mail = mail_to(first, timeout=20, text_contains="from this one to")
            assert mail and moved not in mail["text"] and uma["_username"] in mail["text"], mail


PROMOTE = {
    "PATCH /users/{id}": lambda a, i: a.patch(f"/users/{i}", json={"role": "admin"}),
    "PUT /api/user-management/users/{id}": lambda a, i: a.put(f"/api/user-management/users/{i}", json={"role": "admin"}),
    "PATCH /api/user-management/users/{id}/role": lambda a, i: a.patch(f"/api/user-management/users/{i}/role",
                                                                     json={"new_role": "admin"}),
}


@pytest.mark.parametrize("route", sorted(PROMOTE))
def test_each_promotion_route_takes_back_a_password_an_administrator_chose(admin, uma, route):
    chosen_by_its_maker(admin, uma)
    r = PROMOTE[route](admin, uma["id"])
    assert r.status_code == 200, r.text
    taken = r.json()["promotion_password_reset"]
    assert taken is not None and (taken["emailed"] or taken["reset_link"]), taken
    assert not _signs_in(uma["_username"], uma["_password"])


def test_a_promotion_takes_back_a_password_that_lately_replaced_one_an_administrator_chose(admin, uma):
    chosen_by_its_maker(admin, uma)
    client = _set_own_password(uma)
    assert _mark(uma["id"])[1] is False
    (listed,) = [u for u in admin.get("/users").json() if u["id"] == uma["id"]]
    assert listed["password_set_by_other"] is None and listed["password_lately_set_by_other"]["by"] == "admin"
    r = admin.patch(f"/api/user-management/users/{uma['id']}/role", json={"new_role": "admin"})
    assert r.status_code == 200, r.text
    taken = r.json()["promotion_password_reset"]
    assert taken is not None and (taken["emailed"] or taken["reset_link"]), taken
    assert not _signs_in(uma["_username"], OWN)
    assert client.get("/users/me").status_code == 401, "the session made with it ended"


@pytest.mark.parametrize("said, stays", [({}, False), ({"choose_new_password": False}, True)],
                         ids=["nothing said", "no new one"])
def test_a_password_of_the_persons_own_ends_unless_the_administrator_says_it_may_stay(admin, uma, said, stays):
    _set_own_password(uma)
    # Whoever made the account chose its first password: that one ended 15 days ago.
    psql(f"UPDATE users SET password_set_by_other_ended_at = now() - interval '15 days' WHERE id = '{uma['id']}'")
    asked = admin.get(f"/users/{uma['id']}/promotion").json()
    assert (asked["new_password"], asked["address"], asked["added"]) == ("asked", "", []), asked
    r = admin.patch(f"/api/user-management/users/{uma['id']}/role", json={"new_role": "admin", **said})
    assert r.status_code == 200, r.text
    taken = r.json()["promotion_password_reset"]
    assert (taken is None) is stays and (stays or taken["why"] == "asked"), taken
    assert _signs_in(uma["_username"], OWN) is stays
    row = psql("SELECT action || ' ' || (details::json ->> 'reason') FROM audit_logs WHERE action LIKE "
               f"'password_%_at_promotion' AND resource_id = '{uma['id']}'")
    assert row == ("password_kept_at_promotion asked" if stays else "password_reset_at_promotion asked")


def test_an_administrator_holding_a_password_another_chose_may_not_approve(admin, uma):
    with second_admin(admin, independent=True) as (fay, _fay_client), \
            second_admin(admin, independent=True) as (_quinn, _quinn_client):
        # The session's administrator sets fay's password: someone else chose it.
        chosen = "Admin-Chose-For-Fay-9x!"
        assert admin.patch(f"/users/{fay['id']}", json={"password": chosen}).status_code == 200
        fay["_password"] = chosen
        fay_client = signed_in(fay)
        assert _mark(fay["id"])[1] is True
        # The session's administrator makes the first change to uma, and asks for a second: held, since
        # quinn may approve it.
        assert admin.patch(f"/users/{uma['id']}", json={"email": f"{uma['_username']}-a@example.com"}).status_code == 200
        r = admin.post(f"/users/{uma['id']}/reset-link")
        assert r.status_code == 202, r.text
        change_id = r.json()["request"]["id"]
        listed = {q["id"]: q for q in fay_client.get("/admin/credential-requests").json()["requests"]}
        assert listed[change_id]["can_approve"] is False
        assert listed[change_id]["cannot_approve"] == "You cannot approve this: your password was set by someone else."
        refused = fay_client.post(f"/admin/credential-requests/{change_id}/approve")
        assert refused.status_code == 403 and "Your current password was set by someone else" in refused.text
        # Her own does not make her one at once: whoever chose the other could have set it as her.
        fay_client = _set_own_password(fay)
        refused = fay_client.post(f"/admin/credential-requests/{change_id}/approve")
        assert refused.status_code == 403 and "in the last 14 days your password was" in refused.text
        # 14 days later she may.
        make_independent(fay["id"])
        approved = fay_client.post(f"/admin/credential-requests/{change_id}/approve")
        assert approved.status_code == 200, approved.text


def _restart_web():
    r = subprocess.run(["docker", "restart", API], capture_output=True, text=True, timeout=180)
    if r.returncode != 0:
        pytest.skip(f"cannot restart the web container: {r.stderr[:200]}")
    deadline = time.time() + 180
    while time.time() < deadline:
        try:
            if requests.get(f"{BASE_URL}/health", timeout=5).status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(2)
    pytest.fail("the web container did not come back")


def test_the_start_marks_existing_accounts_from_the_audit_log(admin, uma, delegate):
    d_account, d_client = delegate
    made = admin.create_user(role="user")                        # an administrator chose its password
    own = admin.create_user(role="user")
    try:
        chosen_by_its_maker(admin, made)
        _set_own_password(own)                                   # then changed it themselves
        _delegate_sets_the_password(d_client, uma)               # a delegate's link, used
        # As on a deployment upgraded from a release without the columns.
        psql("ALTER TABLE users DROP COLUMN password_set_by, DROP COLUMN password_set_by_other_at")
        _restart_web()
        admin.login(*admin._credentials)
        assert _mark(made["id"]) == (psql("SELECT id FROM users WHERE username = 'admin'"), True)
        assert _mark(own["id"]) == (None, False)
        assert _mark(uma["id"]) == (d_account["id"], True)
        # Filled once: what the app records afterwards is not overwritten at the next start.
        psql(f"UPDATE users SET password_set_by = NULL, password_set_by_other_at = NULL WHERE id = '{made['id']}'")
        _restart_web()
        admin.login(*admin._credentials)
        assert _mark(made["id"]) == (None, False)
    finally:
        for account in (made, own):
            admin.delete_user(account["id"])
