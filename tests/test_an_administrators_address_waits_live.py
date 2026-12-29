"""Live, with a mailbox: whoever reads an address the account once changed to gets no link to an administrator's
account, neither from the promotion nor from "Forgot your password?" afterwards.

Somebody signed in to the account moved its address, long ago, whether an administrator had once chosen its password or
nobody but the person ever had. An administrator makes the person one, is told of the change and handed the link, and
the person chooses their password with it. Then "Forgot your password?" answers as always and mails nothing, until the
person has typed the code sent to the address, or another administrator has confirmed it. test_an_administrators_
address_waits.py has the rules offline.
"""
import re
import time

import pytest
import requests

from conftest import ApiClient, BASE_URL, personal, unique
from _account_change_helpers import (MAILPIT_URL, mail_sink, mail_to, make_independent, notifications, psql,
                                     second_admin)
from test_password_origin_live import _restart_web

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(not MAILPIT_URL, reason="no Mailpit sink to read the email from")]
FIRST, THEIRS = "First-Password-8x!", "Chosen-With-A-Link-8x!"


def _mails(address, subject):
    found = requests.get(f"{MAILPIT_URL}/api/v1/search", params={"query": f"to:{address}"}, timeout=10).json()
    return [m["ID"] for m in found["messages"] if subject in (m.get("Subject") or "")]


def _read(message_id):
    return requests.get(f"{MAILPIT_URL}/api/v1/message/{message_id}", timeout=10).json()


def _signed_in(name, password):
    client = ApiClient(BASE_URL)
    client.login(name, password)
    return client


def _forgets(who, address, *, mailed, before=None):
    """"Forgot your password?" for ``who``: the same answer as for a name nobody has. Whether a link was mailed to
    ``address``, and the token in it."""
    before = _mails(address, "Reset your password") if before is None else before
    asked = [requests.post(f"{BASE_URL}/auth/forgot-password", json={"identifier": one}, timeout=20)
             for one in (who, unique("nobody"))]
    assert {a.status_code for a in asked} == {202} and asked[0].json() == asked[1].json()
    differ = ("date", "x-request-id", "x-ratelimit-remaining", "x-ratelimit-reset")       # of any two answers
    kept = [{k: v for k, v in a.headers.items() if k.lower() not in differ} for a in asked]
    assert kept[0] == kept[1]
    deadline = time.time() + (20 if mailed else 5)
    while time.time() < deadline:
        new = [i for i in _mails(address, "Reset your password") if i not in before]
        if new:
            assert mailed, f"a link went to {address}"
            return re.search(r"\?reset=([A-Za-z0-9_\-]+)", _read(new[0])["HTML"]).group(1)
        time.sleep(0.5)
    assert not mailed, f"no link reached {address}"
    return None


def _code_in_the_mail(address, subject):
    deadline, sent = time.time() + 20, []
    while not sent and time.time() < deadline:
        time.sleep(0.5)
        sent = _mails(address, subject)
    return re.search(r"<h1[^>]*>\s*([0-9a-f]+)\s*</h1>", _read(sent[0])["HTML"]).group(1)


def _changes_the_address(admin, account, address):
    """Whoever is signed in to ``account`` changes its address, with a code from the new mailbox where the vault always
    asks for one (a personal deployment)."""
    client = _signed_in(account["_username"], account["_password"])
    if not personal():
        r = client.patch("/users/me", json={"email": address, "current_password": account["_password"]})
    else:
        with mail_sink(admin):
            r = client.post("/users/me/request-email-change", json={"new_email": address,
                                                                    "current_password": account["_password"]})
            assert r.status_code == 202, r.text
            r = client.post("/users/me/confirm-email-change", json={"code": _code_in_the_mail(address, "")})
    assert r.status_code == 200, r.text


@pytest.fixture
def moved(admin):
    """moved(once_set_by_an_administrator) -> (account, the address somebody signed in to it changed to 90 days ago)."""
    made, held = [], admin.get("/settings").json()
    wanted = {"password_reset_enabled": True} | ({} if personal() else {"email_change_requires_verification": False})
    before = {name: held[name] for name in wanted}
    r = admin.put("/settings", json=wanted)
    assert r.status_code == 200, r.text

    def move(once_set_by_an_administrator, handed_a_link=False):
        account = admin.create_user(role="user")
        made.append(account["id"])
        name = account["_username"]
        if handed_a_link:                                   # which keeps the address the account had then
            assert admin.post(f"/users/{account['id']}/reset-link").status_code == 200
        if once_set_by_an_administrator:
            r = _signed_in(name, account["_password"]).patch(
                "/users/me", json={"current_password": account["_password"], "new_password": FIRST})
            assert r.status_code == 200, r.text
            account["_password"] = FIRST
            psql("UPDATE users SET password_known_since = now() - interval '200 days', "
                 f"password_set_by_other_ended_at = now() - interval '199 days' WHERE id = '{account['id']}'")
        else:                                               # nobody but the person ever set one
            psql("UPDATE users SET password_set_by = NULL, password_set_by_other_at = NULL, "
                 "password_known_since = NULL, password_set_by_other_ended_at = NULL "
                 f"WHERE id = '{account['id']}'")
        address = f"moved-{name}@example.com"
        _changes_the_address(admin, account, address)
        psql(f"UPDATE users SET email_by_account_at = now() - interval '90 days' WHERE id = '{account['id']}'")
        return account, address
    try:
        yield move
    finally:
        admin.put("/settings", json=before)
        for account_id in made:
            admin.delete_user(account_id)


@pytest.mark.parametrize("once_set_by_an_administrator", [True, False], ids=[
    "an administrator once chose the password", "nobody but the person ever did"])
def test_no_link_to_an_administrators_account_reaches_an_address_it_chose_itself(admin, moved,
                                                                                once_set_by_an_administrator):
    account, address = moved(once_set_by_an_administrator)
    name = account["_username"]
    with mail_sink(admin):
        _forgets(name, address, mailed=True)                # an ordinary account's: as ever
        before = _mails(address, "Reset your password")
        asked = admin.get(f"/users/{account['id']}/promotion").json()
        assert asked["new_password"] == "needed" and f"to {address} themselves on " in asked["address"], asked
        r = admin.patch(f"/users/{account['id']}", json={"role": "admin", "choose_new_password": False})
        assert r.status_code == 200, r.text
        taken = r.json()["promotion_password_reset"]
        assert taken["emailed"] is False and taken["reset_link"], taken
        _forgets(name, address, mailed=False, before=before)
        # The link that was handed over still works after that.
        token = taken["reset_link"].split("?reset=")[1]
        assert requests.post(f"{BASE_URL}/reset/{token}", json={"new_password": THEIRS}, timeout=20).status_code == 200
        for who in (name, address):
            _forgets(who, address, mailed=False, before=before)
        assert admin.post(f"/users/{account['id']}/send-reset-link").status_code >= 400
        assert _mails(address, "Reset your password") == before

        person = _signed_in(name, THEIRS)
        assert person.get("/users/me").json()["email_waits"]["ask"] is True
        assert person.post("/users/me/email/confirmation/request").status_code == 202
        code = _code_in_the_mail(address, "Confirm your email address")
        r = person.post("/users/me/email/confirmation", json={"code": code})
        assert r.status_code in (200, 204), r.text
        assert person.get("/users/me").json().get("email_waits") is None
        token = _forgets(name, address, mailed=True, before=before)
        assert token


def test_another_administrators_confirmation_lets_links_go_there_again(admin, moved):
    account, address = moved(False)
    with mail_sink(admin), second_admin(admin, independent=True) as (_other, other):
        before = _mails(address, "Reset your password")
        r = admin.patch(f"/users/{account['id']}", json={"role": "admin"})
        assert r.status_code == 200 and r.json()["promotion_password_reset"]["reset_link"], r.text
        _forgets(account["_username"], address, mailed=False, before=before)
        make_independent(account["id"])                     # as if the promotion were 15 days old
        listed = next(u for u in other.get("/users").json() if u["id"] == account["id"])
        assert listed["email_confirm_wanted"] is True and listed["email_waits"] == {}
        r = other.patch(f"/users/{account['id']}", json={"confirm_email": address})
        assert r.status_code == 200, r.text
        _forgets(account["_username"], address, mailed=True, before=before)


def test_an_update_reads_who_changed_their_address_from_the_audit_log(admin, moved):
    """As on a vault from before 0.43.0: who was made an administrator after such a change gets links for 14 days
    more and is told, at the address before too; who is made one after the update gets none there; and an address an
    administrator wrote goes on getting its links."""
    (one, address), (later, later_address) = moved(False, handed_a_link=True), moved(False)
    given = admin.create_user(role="user")
    r = admin.patch(f"/users/{one['id']}", json={"role": "admin"})
    assert r.status_code == 200, r.text
    token = r.json()["promotion_password_reset"]["reset_link"].split("?reset=")[1]
    assert requests.post(f"{BASE_URL}/reset/{token}", json={"new_password": THEIRS}, timeout=20).status_code == 200
    try:
        with mail_sink(admin):
            psql("ALTER TABLE users DROP COLUMN email_given_for, DROP COLUMN email_by_account_at, "
                 "DROP COLUMN email_waits_from, DROP COLUMN email_waits_told_at, DROP COLUMN email_unproven_at, "
                 "DROP COLUMN email_unproven_before, DROP COLUMN password_known_since")
            _restart_web()
            admin.login(*admin._credentials)
            held = psql("SELECT email_by_account_at IS NOT NULL, email_unproven_before, "
                        f"round(extract(epoch FROM email_waits_from - now() AT TIME ZONE 'utc') / 86400) FROM users "
                        f"WHERE id = '{one['id']}'")
            assert held == f"t|{one['email']}|14"
            # An administrator chose its first password; on a personal vault, the person did, who was invited.
            assert psql(f"SELECT password_known_since IS NOT NULL FROM users WHERE id = '{given['id']}'"
                        ) == ("f" if personal() else "t")
            assert psql(f"SELECT email_given_for IS NOT NULL, email_waits_from FROM users WHERE id = '{given['id']}'"
                        ) == "t|"
            person = _signed_in(one["_username"], THEIRS)
            assert "Confirm your email address" in [n["title"] for n in notifications(person)]
            title = f"{one['_username']} has an email address to confirm"
            assert [n["title"] for n in notifications(admin)].count(title) == 1
            assert mail_to(address, text_contains="confirm it under Your account")
            warned = mail_to(one["email"], text_contains="before you became an administrator")
            assert warned and address not in warned["text"]
            _forgets(one["_username"], address, mailed=True)
            assert person.put("/users/me/email/question").status_code == 204
            _forgets(one["_username"], address, mailed=False)

            before = _mails(later_address, "Reset your password")
            taken = admin.patch(f"/users/{later['id']}", json={"role": "admin"}).json()["promotion_password_reset"]
            assert taken["emailed"] is False and taken["reset_link"], taken
            _forgets(later["_username"], later_address, mailed=False, before=before)
            taken = admin.patch(f"/users/{given['id']}", json={"role": "admin"}).json()["promotion_password_reset"]
            assert taken["emailed"] is True, taken
            _restart_web()                                  # told once
            admin.login(*admin._credentials)
            assert [n["title"] for n in notifications(admin)].count(title) == 1
    finally:
        admin.delete_user(given["id"])
