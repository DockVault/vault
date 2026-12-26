"""Live: nobody approves their own request as a colleague whose password they set.

mallory and bob are administrators independent of each other, and bob has no authenticator. A request of mallory's
waits that bob may approve. mallory sets bob's password (one change, which asks nobody), signs in as bob, changes the
password under Your account, so that the vault takes it for bob's own, sets an authenticator up where the approval
asks for a code, and approves the request as bob: refused, with the reason, in the list and by the route, until 14
days have passed. For each kind of approval by a second person: a change to sign-in details, the auditor right, a
compliance case, a legal hold and a directory's administrator request.

test_second_person_sign_in.py has the rule offline, to the second.
"""
import json
import uuid
from types import SimpleNamespace

import pytest

from _account_change_helpers import in_api_container, psql, second_admin, signed_in
from _auditor_helpers import (compliance_receipt, forget_grants, grant_right, new_auditor_account, two_admins)
from _sf_helpers import enroll_totp
from conftest import unique

pytestmark = pytest.mark.integration

SAID = ("in the last 14 days your password was, or may have been, one you had not chosen yourself, or someone else "
        "changed how you sign in")
CHOSEN, AS_BOB = "Mallory-Chose-This-8x!", "Mallory-As-Bob-Pw-8x!"
TEXT = {"purpose": "internal_investigation", "legal_basis": "legal_obligation",
        "justification": "Suspected exfiltration of client records, ticket SEC-2041.",
        "owner_note": "Your vault is part of an internal review; nothing is changed in it."}


def _receipt(who, action):
    return compliance_receipt(who.client, action, who.account["_password"], who.codes)


def _forget_holds_and_cases(case_id, vault_id):
    psql(f"UPDATE legal_hold_vaults SET released_at = now() WHERE case_id = '{case_id}' AND released_at IS NULL")
    for table in ("held_files", "held_folders", "held_name_history"):
        psql(f"DELETE FROM {table} WHERE vault_id = '{vault_id}'")
    psql(f"DELETE FROM compliance_cases WHERE id = '{case_id}'")
    in_api_container("from app.core import legal_hold_marker\nlegal_hold_marker.check_at_start()\n")


# --------------------------------------------------------------------------- the five kinds
# Each yields (what bob's list says: may he, why not), (his approval), (whether it was made).

def _a_sign_in_change(admin, mallory):
    carol = admin.create_user()
    try:
        first = mallory.client.patch(f"/users/{carol['id']}", json={"password": "Carols-Next-Pw-8x!"})
        assert first.status_code == 200, first.text
        held = mallory.client.post(f"/users/{carol['id']}/reset-link")
        assert held.status_code == 202, held.text
        change = held.json()["request"]["id"]

        def listed(bob):
            (row,) = [q for q in bob.client.get("/admin/credential-requests").json()["requests"] if q["id"] == change]
            return row["can_approve"], row["cannot_approve"]
        yield (listed, lambda bob: bob.client.post(f"/admin/credential-requests/{change}/approve"),
               lambda: psql(f"SELECT status FROM credential_changes WHERE id = '{change}'") == "approved")
    finally:
        admin.delete_user(carol["id"])


def _an_auditors_right(admin, mallory):
    uma, _uma_c, _codes = new_auditor_account(admin)
    try:
        r = mallory.client.post("/compliance/auditor-grants", json={"user_id": uma["id"]},
                                headers=_receipt(mallory, "compliance.grant.propose"))
        assert r.status_code == 201, r.text
        grant = r.json()["id"]

        def listed(bob):
            (row,) = [g for g in bob.client.get("/compliance/auditors").json()["grants"] if g["id"] == grant]
            return row["you_may_approve"], (row["why_not"] or {}).get("text")
        yield (listed, lambda bob: bob.client.post(f"/compliance/auditor-grants/{grant}/approve",
                                                   headers=_receipt(bob, "compliance.grant.approve")),
               lambda: psql(f"SELECT status FROM auditor_grants WHERE id = '{grant}'") == "active")
    finally:
        forget_grants(uma["id"])
        admin.delete_user(uma["id"])


def _a_case(admin, _mallory):
    vault, case = admin.create_vault(name=unique("second-person")), None
    with two_admins(admin) as others:                  # who gave the auditor the right: neither mallory nor bob
        uma, uma_c, codes = new_auditor_account(admin)
        try:
            grant_right(others, uma["id"])
            r = uma_c.post("/compliance/cases", json={"scope": [{"kind": "vault", "target_id": vault["id"]}], **TEXT},
                           headers=compliance_receipt(uma_c, "compliance.case.request", uma["_password"], codes))
            assert r.status_code == 201, r.text
            case = r.json()["id"]

            def listed(bob):
                may = bob.client.get(f"/compliance/cases/{case}").json()["you_may"]["approve"]
                return may["may"], (may["why_not"] or {}).get("text")
            yield (listed, lambda bob: bob.client.post(
                f"/compliance/cases/{case}/approve",
                headers={**_receipt(bob, "compliance.case.approve"), "If-Match": '"1"'}),
                lambda: psql(f"SELECT status FROM compliance_cases WHERE id = '{case}'") == "active")
        finally:
            if case:
                _forget_holds_and_cases(case, vault["id"])
            forget_grants(uma["id"])
            admin.delete_user(uma["id"])
            admin.delete_vault(vault["id"])


def _a_hold(admin, mallory):
    vault, case = admin.create_vault(name=unique("second-person")), None
    try:
        r = mallory.client.post("/compliance/holds", json={"vault_ids": [vault["id"]], **TEXT,
                                                           "purpose": "litigation_hold"},
                                headers=_receipt(mallory, "compliance.hold.place"))
        assert r.status_code == 201, r.text
        case = r.json()["id"]

        def listed(bob):
            (row,) = [h for h in bob.client.get("/compliance/holds").json()["cases"] if h["id"] == case]
            return row["you_may"]["confirm"]["may"], (row["you_may"]["confirm"]["why_not"] or {}).get("text")
        yield (listed, lambda bob: bob.client.post(f"/compliance/cases/{case}/hold/confirm",
                                                   headers=_receipt(bob, "compliance.hold.decide")),
               lambda: psql(f"SELECT count(*) FROM legal_hold_vaults WHERE case_id = '{case}' "
                            "AND confirmed_at IS NOT NULL") == "1")
    finally:
        if case:
            _forget_holds_and_cases(case, vault["id"])
        admin.delete_vault(vault["id"])


def _a_directory_request(admin, mallory):
    """What a sign-in through a provider with a group mapped to the administrator role leaves waiting. No provider is
    reachable here, so the rows are written as the sign-in writes them. mallory changed carol's sign-in details, so
    she may not decide it herself."""
    carol, provider = admin.create_user(), str(uuid.uuid4())
    try:
        first = mallory.client.patch(f"/users/{carol['id']}", json={"password": "Carols-Next-Pw-8x!"})
        assert first.status_code == 200, first.text
        request = in_api_container(f"""
import uuid
from datetime import datetime, timedelta
from app.core.database import get_db_context
from app.core.models import SsoAdminRequest, SsoGroupMapping, SsoProvider
now, provider, request = datetime.utcnow(), uuid.UUID({provider!r}), uuid.uuid4()
with get_db_context() as db:
    db.add(SsoProvider(id=provider, state="enabled", kind="oidc", name="contoso-" + provider.hex[:6], label="Contoso",
                       issuer="https://idp.example/", client_id="c", policy={{"sso_admin_mapping": True}}))
    db.flush()
    db.add(SsoGroupMapping(provider_id=provider, provider_group="vault-admins", role="admin"))
    db.add(SsoAdminRequest(id=request, user_id=uuid.UUID({carol['id']!r}), provider_id=provider,
                           provider_group="vault-admins", requested_at=now, expires_at=now + timedelta(days=7)))
    db.commit()
print("REQUEST=" + str(request))
""").stdout.split("REQUEST=")[1].split()[0]

        def listed(bob):
            (row,) = [q for q in bob.client.get("/admin/sso/admin-requests").json()["held"] if q["id"] == request]
            return row["you_may_decide"], row["refusal"]
        yield (listed, lambda bob: bob.client.post(f"/admin/sso/admin-requests/{request}/approve",
                                                   headers=_receipt(bob, "admin.auth_policy.write")),
               lambda: psql(f"SELECT role FROM users WHERE id = '{carol['id']}'").lower() == "admin")
    finally:
        psql(f"DELETE FROM sso_providers WHERE id = '{provider}'")
        admin.delete_user(carol["id"])


KINDS = {"a change to sign-in details": _a_sign_in_change, "the auditor right": _an_auditors_right,
         "a compliance case": _a_case, "a legal hold": _a_hold, "a directory request": _a_directory_request}


@pytest.fixture
def mallory(admin):
    with second_admin(admin, independent=True) as (account, client):
        _seed, codes = enroll_totp(account, client)
        yield SimpleNamespace(account=account, client=client, codes=codes)


@pytest.fixture
def bob(admin):
    with second_admin(admin, independent=True) as (account, client):
        yield SimpleNamespace(account=account, client=client, codes=None)


@pytest.fixture
def waiting(request, admin, mallory):
    steps = KINDS[request.param](admin, mallory)
    yield next(steps)
    for _ in steps:
        pass


def _take_over(mallory, bob):
    """One change to bob's sign-in details, then everything as bob."""
    r = mallory.client.patch(f"/users/{bob.account['id']}", json={"password": CHOSEN})
    assert r.status_code == 200, r.text
    bob.account["_password"] = CHOSEN
    as_bob = signed_in(bob.account)
    r = as_bob.patch("/users/me", json={"current_password": CHOSEN, "new_password": AS_BOB})
    assert r.status_code == 200, r.text
    bob.account["_password"] = AS_BOB
    bob.client = signed_in(bob.account)
    _seed, bob.codes = enroll_totp(bob.account, bob.client)
    assert psql(f"SELECT password_set_by_other_at IS NULL FROM users WHERE id = '{bob.account['id']}'") == "t", \
        "the vault takes the password for bob's own"


def _what_was_changed(bob, days):
    """Date what mallory changed for bob, and the end of her password, ``days`` back."""
    psql(f"UPDATE users SET password_set_by_other_ended_at = (now() AT TIME ZONE 'utc') - interval '{days}' "
         f"WHERE id = '{bob.account['id']}'")
    psql(f"UPDATE credential_changes SET applied_at = (now() AT TIME ZONE 'utc') - interval '{days}' "
         f"WHERE target_user_id = '{bob.account['id']}'")


@pytest.mark.parametrize("waiting", sorted(KINDS), indirect=True)
def test_who_set_a_colleagues_password_does_not_approve_as_the_colleague(mallory, bob, waiting):
    listed, approve, made = waiting
    assert listed(bob) == (True, None), "bob himself may approve it"
    _take_over(mallory, bob)
    for days in ("0 days", "13 days 23 hours 58 minutes"):
        _what_was_changed(bob, days)
        may, why = listed(bob)
        assert may is False and SAID in why, (days, why)
        refused = approve(bob)
        assert refused.status_code in (403, 409) and SAID in json.dumps(refused.json(), ensure_ascii=False), refused.text
        assert not made()
    _what_was_changed(bob, "14 days")
    assert listed(bob) == (True, None)
    approved = approve(bob)
    assert approved.status_code == 200, approved.text
    assert made()
