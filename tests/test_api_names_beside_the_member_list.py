"""An account id never turns into a name beside the member list, on the running vault (PostgreSQL): where people find
each other by their exact username only, a person who has nothing but somebody's account id gives it access to a vault,
funds the vault with it, sends it a share, and reads the username neither in their own activity, nor among who gave the
vault its storage, nor among who opened the share, nor in the notice of a grant a second account of theirs made. A
contact, and what an administrator reads, are the controls. tests/test_names_beside_the_member_list.py and
tests/test_access_notices.py hold the rule offline."""
import json

import pytest

from _account_change_helpers import notifications, signed_in
from conftest import personal, unique

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(personal(), reason="a personal vault reaches contacts only, whom everybody may name")]

GIB = 1024 ** 3


def _ok(r, *codes):
    assert r.status_code in (codes or (200, 201, 202)), (r.request.method, r.request.url, r.status_code, r.text)
    return r.json()


@pytest.fixture
def circle(admin):
    """vera's vault, which mona, a second account she trusts, manages with her; cleo, vera's contact; dan, a stranger
    whose account id is all that vera has. People find each other by their exact username only."""
    people, clients, vault = {}, {}, None
    was = _ok(admin.get("/settings"))["directory_discovery"]
    try:
        for name in ("vera", "mona", "cleo", "dan"):
            people[name] = admin.create_user(username=unique(name), role="user")
            clients[name] = signed_in(people[name])
        _ok(admin.put("/settings", json={"directory_discovery": "exact_username", "sharing_enabled": True}))
        vera = clients["vera"]
        _ok(vera.post("/contacts/requests", json={"username": people["cleo"]["_username"]}))
        asked, = _ok(clients["cleo"].get("/contacts/requests"))["incoming"]
        _ok(clients["cleo"].post(f"/contacts/requests/{asked['id']}/accept"))
        vault = vera.create_vault()["id"]
        _ok(vera.post(f"/vaults/{vault}/permissions", json={"user_id": people["mona"]["id"], "level": "manage"}))
        yield {"people": people, "clients": clients, "vault": vault}
    finally:
        _ok(admin.put("/settings", json={"directory_discovery": was}))
        if vault is not None:
            clients["vera"].delete_vault(vault)
        for user in people.values():
            admin.delete_user(user["id"])


def _names(circle, *names):
    return {circle["people"][name]["id"]: circle["people"][name]["_username"] for name in names}


def _granted(events):
    return {e["details"]["user_id"]: e["details"]["username"] for e in events
            if e["action"] == "vault_permission_granted"}


def test_giving_an_account_id_access_names_nobody_in_ones_own_activity(circle, admin):
    vera, people, vault = circle["clients"]["vera"], circle["people"], circle["vault"]
    for name in ("dan", "cleo"):
        _ok(vera.post(f"/vaults/{vault}/permissions", json={"user_id": people[name]["id"], "level": "read"}))
    told = {**dict.fromkeys(_names(circle, "mona", "dan")), **_names(circle, "cleo")}
    recent = _ok(vera.get("/api/dashboard/recent-events", params={"limit": 100}))
    assert _granted(recent) == told
    own = _ok(vera.get(f"/api/user-management/users/{people['vera']['id']}/activity"))
    dan, cleo = people["dan"], people["cleo"]
    for feed in (json.dumps(recent), json.dumps(own)):
        assert dan["_username"] not in feed and dan["id"] in feed and cleo["_username"] in feed
    # An administrator reads vera's rows as they were written.
    theirs = json.dumps(_ok(admin.get(f"/api/user-management/users/{people['vera']['id']}/activity")))
    assert all(people[name]["_username"] in theirs for name in ("mona", "dan", "cleo"))
    # The member list agrees.
    listed = {row["user_id"]: row["username"] for row in _ok(vera.get(f"/vaults/{vault}/permissions"))}
    assert {user: listed[user] for user in told} == told


def test_who_gave_a_vault_its_storage_is_named_as_in_the_member_list(circle):
    clients, people, vault = circle["clients"], circle["people"], circle["vault"]
    _ok(clients["vera"].post(f"/vaults/{vault}/permissions", json={"user_id": people["cleo"]["id"], "level": "manage"}))
    for name in ("mona", "cleo"):
        _ok(clients[name].put(f"/vaults/{vault}/storage", json={"granted_bytes": GIB}))

    def contributors(client):
        return {c["user_id"]: c["username"] for c in _ok(client.get(f"/vaults/{vault}/storage"))["contributors"]}
    assert contributors(clients["vera"]) == {**_names(circle, "vera", "cleo"), people["mona"]["id"]: None}
    # mona is told the owner and herself; cleo is a contact of vera's, not of hers.
    assert contributors(clients["mona"]) == {**_names(circle, "vera", "mona"), people["cleo"]["id"]: None}


def test_who_opened_a_share_sent_to_an_account_id_is_not_named(circle, admin):
    clients, people = circle["clients"], circle["people"]
    vera = clients["vera"]
    tag = _ok(admin.post("/share-tags", json={"name": unique("names"), "auto_enroll_new_users": True,
                                              "allowed_audiences": ["users"], "max_recipients_cap": 10}))
    share = _ok(vera.post("/shares", json={
        "vault_id": circle["vault"], "tag_id": tag["id"], "target_type": "vault", "claim_audience": "users",
        "audience_user_ids": [people["dan"]["id"], people["cleo"]["id"]]}))
    share_id = share["id"] if "id" in share else share["share"]["id"]
    for name in ("dan", "cleo"):
        _ok(clients[name].post(f"/shares/{share_id}/claim"))

    def opened(client):
        return {c["user_id"]: c["username"] for c in _ok(client.get(f"/shares/{share_id}/claims"))}
    assert opened(vera) == {people["dan"]["id"]: None, **_names(circle, "cleo")}
    assert opened(admin) == _names(circle, "dan", "cleo")
    _ok(vera.post(f"/shares/{share_id}/claims/{people['dan']['id']}/revoke"))
    recent = _ok(vera.get("/api/dashboard/recent-events", params={"limit": 100}))
    taken, = [e["details"] for e in recent if e["action"] == "permission_revoked"]
    assert taken["target_user_id"] == people["dan"]["id"] and taken["target_username"] is None


def test_the_owners_notice_of_a_managers_grant_does_not_name_whom_the_owner_cannot_find(circle):
    clients, people, vault = circle["clients"], circle["people"], circle["vault"]
    for name in ("dan", "cleo"):
        _ok(clients["mona"].post(f"/vaults/{vault}/permissions",
                                 json={"user_id": people[name]["id"], "level": "read"}))
    told = {n["body"] for n in notifications(clients["vera"], "vault_access_granted")}
    assert len(told) == 2
    of_dan, = [body for body in told if people["cleo"]["_username"] not in body]
    assert people["dan"]["_username"] not in of_dan
    assert "gave someone read access to one of your vaults. Their account, whose id starts with " \
           f"{people['dan']['id'][:8]}, was created on" in of_dan
