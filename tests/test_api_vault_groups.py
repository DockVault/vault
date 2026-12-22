"""A person's own groups of vaults on the running vault (app/api/vault_groups_router.py): GET /vaults carries the
caller's own word and nobody else's, changes with it, and says nothing to a temporary credential; many changes at once
stay under the limit; the words go with the vault and the account. The rules of a name are in
tests/test_vault_groups.py.
"""
import concurrent.futures
import uuid

import pytest

from _account_change_helpers import psql
from conftest import ApiClient, unique

ROWS = "SELECT count(*) FROM personal_vault_groups WHERE {} = '{}'"


@pytest.fixture
def two(admin):
    """Ann, with two vaults, and Bob, who reads the first of them."""
    people = [admin.create_user(role="user") for _ in range(2)]
    clients = []
    for p in people:
        clients.append(ApiClient())
        clients[-1].login(p["_username"], p["_password"])
    ann, bob = clients
    vaults = [ann.create_vault(name=unique("grp"))["id"] for _ in range(2)]
    r = ann.post(f"/vaults/{vaults[0]}/permissions", json={"user_id": people[1]["id"], "level": "read"})
    assert r.status_code in (200, 201), r.text
    yield ann, bob, vaults, [p["id"] for p in people]
    for v in vaults:
        ann.delete_vault(v)
    for p in people:
        admin.delete_user(p["id"])


def _put(client, vault, word):
    return client.put(f"/vaults/{vault}/group", json={"group": word})


def _groups(client):
    rows = client.get("/vaults").json()
    assert all("group" in r for r in rows)
    return {r["id"]: r["group"] for r in rows if r["group"]}


def test_the_list_carries_the_callers_own_word_only(two, admin):
    ann, bob, (one, other), _ = two
    before = ann.get("/vaults").headers.get("etag")
    assert _put(ann, one, " Finance ").json() == {"vault_id": one, "group": "Finance"}
    assert _put(bob, one, "From Ann").json()["group"] == "From Ann"
    assert _groups(ann) == {one: "Finance"}
    assert _groups(bob) == {one: "From Ann"}
    assert not {"Finance", "From Ann"} & set(_groups(admin).values()), "nor an administrator's list"
    assert ann.get("/vaults").headers.get("etag") != before, "a list a page kept is out of date"
    assert _put(bob, other, "Finance").status_code == 404, "a vault Bob may not open"

    assert ann.post("/vault-groups/rename", json={"group": "Finance", "to": "Accounts"}).json() == {"group": "Accounts"}
    assert _put(ann, other, "accounts").json()["group"] == "Accounts"
    assert ann.post("/vault-groups/rename", json={"group": "Nothing", "to": "Else"}).status_code == 404
    assert ann.post("/vault-groups/delete", json={"group": "Accounts"}).json() == {"vaults": 2}
    assert _groups(ann) == {} and _groups(bob) == {one: "From Ann"}
    assert {one, other} <= {v["id"] for v in ann.get("/vaults").json()}, "the vaults stay"


def test_a_temporary_credential_is_told_none_and_changes_none(two):
    ann, _, (one, _other), _ = two
    _put(ann, one, "Finance")
    made = ann.post("/auth/temp-credentials", json={"validity_minutes": 30, "note": unique("grp")}).json()
    temp = ApiClient()
    temp.login(made["temp_username"], made["credential"])
    assert _groups(temp) == {}
    assert _put(temp, one, "Mine").status_code == 403
    assert temp.post("/vault-groups/delete", json={"group": "Finance"}).status_code == 403
    assert _groups(ann) == {one: "Finance"}


def test_someone_who_may_not_see_vaults_changes_no_group(two, admin):
    """Mutation: the routes without their check of the right to see vaults: each is answered as before, caught."""
    ann, _, (one, _other), (ann_id, _bob) = two
    _put(ann, one, "Finance")
    r = admin.delete(f"/permissions/users/{ann_id}/revoke/VAULT_VIEW")
    assert r.status_code == 200, r.text
    asked = [_put(ann, one, "Travel"), _put(ann, one, None),
             ann.post("/vault-groups/rename", json={"group": "Finance", "to": "Accounts"}),
             ann.post("/vault-groups/delete", json={"group": "Finance"})]
    r = admin.post(f"/permissions/users/{ann_id}/grant", json={"endpoint_group": "VAULT_VIEW"})     # to delete them
    assert r.status_code == 200, r.text
    assert [r.status_code for r in asked] == [403] * 4, [r.text for r in asked]
    assert psql(f"SELECT name FROM personal_vault_groups WHERE user_id = '{uuid.UUID(ann_id)}'") == "Finance"


def test_the_switch_is_kept_with_the_account(two):
    ann = two[0]
    assert "vault_show_groups" not in ann.get("/users/me/preferences").json()
    assert ann.put("/users/me/preferences", json={"vault_show_groups": "off"}).json()["vault_show_groups"] == "off"
    ann.put("/users/me/preferences", json={"vault_show_groups": "sideways"})
    assert ann.get("/users/me/preferences").json()["vault_show_groups"] == "off"


def test_many_at_once_stay_under_the_limit_and_the_words_go_with_the_vault(two):
    ann, _, (one, other), (ann_id, _bob) = two
    user, vault = uuid.UUID(ann_id), uuid.UUID(one)
    assert _put(ann, one, "Finance").status_code == 200
    # Forty-eight more, on vaults made in the database alone: the fiftieth place goes to one of the two at once.
    psql("WITH made AS (INSERT INTO vaults (id, name, owner_id, type, is_active, size_limit, total_size_bytes, "
         "file_count, team_key_version, dek_version, created_at, updated_at) SELECT gen_random_uuid(), 'x', "
         f"'{user}', 'standard', true, 1024, 0, 0, 1, 1, now(), now() FROM generate_series(1, 50) RETURNING id) "
         f"INSERT INTO personal_vault_groups (user_id, vault_id, name) SELECT '{user}', id, 'Group ' || "
         "least(row_number() OVER (), 48) FROM made")
    try:
        assert int(psql(f"SELECT count(DISTINCT name) FROM personal_vault_groups WHERE user_id = '{user}'")) == 49
        spare = psql("SELECT vault_id FROM personal_vault_groups WHERE user_id = "
                     f"'{user}' AND name = 'Group 48' ORDER BY vault_id LIMIT 1").strip()
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            answers = sorted(r.status_code for r in pool.map(lambda a: _put(ann, *a), [(other, "New one"),
                                                                                       (spare, "New two")]))
        assert answers == [200, 409], answers
        assert int(psql(f"SELECT count(DISTINCT name) FROM personal_vault_groups WHERE user_id = '{user}'")) == 50
    finally:
        psql(f"DELETE FROM vaults WHERE owner_id = '{user}' AND name = 'x' AND size_limit = 1024")
    rows = int(psql(ROWS.format("user_id", user)))
    assert rows <= 2, "the words went with their vaults"
    psql(f"DELETE FROM personal_vault_groups WHERE vault_id <> '{vault}' AND user_id = '{user}'")
    assert _groups(ann) == {one: "Finance"}


def test_the_words_go_with_the_account(admin):
    p = admin.create_user(role="user")
    client = ApiClient()
    client.login(p["_username"], p["_password"])
    vault = admin.create_vault(name=unique("grp"))["id"]
    try:
        admin.post(f"/vaults/{vault}/permissions", json={"user_id": p["id"], "level": "read"})
        assert _put(client, vault, "Finance").status_code == 200
        user = uuid.UUID(p["id"])
        assert int(psql(ROWS.format("user_id", user))) == 1
        admin.delete_user(p["id"])
        assert int(psql(ROWS.format("user_id", user))) == 0
    finally:
        admin.delete_vault(vault)
