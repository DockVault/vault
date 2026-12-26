"""A vault's password is given once: the receipts it gives, against a running vault. The rules one by one, without a
server: test_vault_receipts.py; the page: test_ui_vault_receipts.py."""
import time

import pytest

from conftest import ApiClient, unique
from test_api_temp_passcode_redeem import _mint, _pw_vault_with_file, restore_policy  # noqa: F401 -- a fixture

ONE, OTHER, NEW = "Pw-of-the-first-1!", "Pw-of-the-other-2!", "Pw-new-for-first-3!"
REFUSED, WRONG = "Vault password is required", "Invalid vault password"


@pytest.fixture
def world(admin, request):
    """A person with two vaults, each with a password of its own and a file; and somebody who may read the first."""
    people = []
    for role in ("owner", "reader"):
        user = admin.create_user(username=unique(role))
        request.addfinalizer(lambda i=user["id"]: admin.delete_user(i))
        people.append(_signed_in(user))
    owner, reader = people
    vaults = []
    for password, name in ((ONE, "plan.txt"), (OTHER, "terms.txt")):
        vault = owner.create_vault(name=unique("once"), password=password)
        up = owner.post(f"/vaults/{vault['id']}/files", files=[("files", (name, b"the plan", "text/plain"))],
                        headers={"X-Vault-Password": password})
        up.raise_for_status()
        vaults.append((vault["id"], up.json()["files"][0]["id"]))
    given = owner.post(f"/vaults/{vaults[0][0]}/permissions", json={"user_id": reader.who["id"], "level": "read"},
                       headers={"X-Vault-Password": ONE})
    assert given.status_code in (200, 201), given.text
    return owner, reader, *vaults


def _signed_in(user):
    client = ApiClient()
    client.login(user["_username"], user["_password"])
    client.who = user
    return client


def _give(client, vault, **opening):
    return client.post(f"/vaults/{vault}/receipts", json=opening)


def _open(client, vault, password=ONE):
    answer = _give(client, vault, password=password)
    assert answer.status_code == 200, answer.text
    return answer.json()


def _files(client, vault, receipt):
    return client.get(f"/vaults/{vault}/files", headers={"X-Vault-Receipt": receipt})


def _said(answer):
    body = answer.json()
    return answer.status_code, body["detail"], body.get("reason")


def test_one_password_opens_the_vault_for_everything_and_opens_it_again(world):
    owner, _, (vault, file_id), _ = world
    got = _open(owner, vault)
    assert (got["open_seconds"], got["hours"], got["stored_seconds"]) == (12 * 3600, 12, 15 * 60)
    head = {"X-Vault-Receipt": got["open"]}
    assert [i["name"] for i in _files(owner, vault, got["open"]).json()["items"]] == ["plan.txt"]
    assert owner.get(f"/vaults/{vault}/files/{file_id}/download", headers=head).content == b"the plan"
    folder = owner.post(f"/vaults/{vault}/folders", json={"name": "Docs"}, headers=head)
    assert folder.status_code in (200, 201), folder.text
    up = owner.post(f"/vaults/{vault}/files", files=[("files", ("more.txt", b"more", "text/plain"))], headers=head)
    assert up.status_code in (200, 201), up.text
    # The stored one opens nothing itself, and gives both anew, with the same latest end.
    assert _said(_files(owner, vault, got["stored"])) == (401, REFUSED, None)
    time.sleep(1.1)
    again = _give(owner, vault, stored=got["stored"]).json()
    assert again["open"] != got["open"] and again["open_seconds"] < got["open_seconds"]
    assert _files(owner, vault, again["open"]).status_code == 200
    assert _said(_give(owner, vault, stored=got["open"])) == (401, REFUSED, None)


def test_it_is_worth_nothing_to_anybody_or_anywhere_else(world):
    """Nor to another sign-in of the same person. And no refusal of one uses up an attempt at the password: there are
    five in five minutes."""
    owner, reader, (vault, _), (second, _) = world
    got = _open(owner, vault)
    second_sign_in = _signed_in(owner.who)
    for client, where in ((reader, vault), (second_sign_in, vault), (owner, second)):
        for _ in range(3):
            assert _said(_files(client, where, got["open"])) == (401, REFUSED, None)
            assert _said(_give(client, where, stored=got["stored"])) == (401, REFUSED, None)
    for client in (owner, reader, second_sign_in):
        _open(client, vault)
    assert _said(_give(reader, vault, password="neither")) == (401, WRONG, None)
    # Access taken away is asked before what a receipt is worth.
    its = _open(reader, vault)["open"]
    owner.delete(f"/vaults/{vault}/permissions/{reader.who['id']}",
                 headers={"X-Vault-Password": ONE}).raise_for_status()
    assert _files(reader, vault, its).status_code in (403, 404)


def test_it_ends_with_the_password_and_with_the_sign_in(world):
    owner, reader, (vault, _), _ = world
    mine, its = _open(owner, vault), _open(reader, vault)
    owner.put(f"/vaults/{vault}/password", json={"current_password": ONE, "new_password": NEW}).raise_for_status()
    for client, held in ((owner, mine), (reader, its)):
        assert _said(_files(client, vault, held["open"])) == (401, REFUSED, "password_changed")
        assert _said(_give(client, vault, stored=held["stored"])) == (401, REFUSED, "password_changed")
    held = _open(reader, vault, NEW)["open"]
    assert reader.post("/auth/sign-out").status_code in (200, 204)
    assert _files(reader, vault, held).status_code == 401
    assert _said(_files(_signed_in(reader.who), vault, held)) == (401, REFUSED, None)


def test_a_copy_takes_one_for_each_of_the_two_vaults(world):
    owner, _, (vault, file_id), (second, _) = world
    here, there = _open(owner, vault)["open"], _open(owner, second, OTHER)["open"]

    def copy(source, dest):
        return owner.post(f"/vaults/{vault}/files/{file_id}/copy", json={"dest_vault_id": second},
                          headers={"X-Vault-Receipt": source, "X-Dest-Vault-Receipt": dest})
    assert copy(there, here).status_code == copy(here, here).status_code == copy(there, there).status_code == 401
    done = copy(here, there)
    assert done.status_code in (200, 201), done.text
    assert len(_files(owner, second, there).json()["items"]) == 2


def test_a_file_is_sent_in_a_chat_with_one(world, admin):
    owner, reader, (vault, file_id), _ = world
    talk = owner.post("/chat/conversations", json={"people": [reader.who["id"]]})
    if talk.status_code not in (200, 201):
        pytest.skip(f"chats are off here: {talk.text}")
    where = f"/chat/conversations/{talk.json()['conversation']['id']}/messages"
    got = _open(owner, vault)

    def send(receipt):
        return owner.post(where, json={"body": "here", "files": [{"vault_id": vault, "file_id": file_id}],
                                       "vault_receipts": {vault: receipt}, "client_id": unique("m")})
    assert send(got["stored"]).status_code in (400, 401, 403)
    sent = send(got["open"])
    assert sent.status_code in (200, 201), sent.text


def test_what_deletes_a_vault_or_changes_its_password_takes_the_password_itself(world):
    owner, _, (vault, _), _ = world
    head = {"X-Vault-Receipt": _open(owner, vault)["open"]}
    assert owner.post(f"/vaults/{vault}/delete", headers=head).status_code == 401
    assert owner.get(f"/vaults/{vault}").status_code == 200
    changed = owner.put(f"/vaults/{vault}/password", json={"current_password": None, "new_password": NEW}, headers=head)
    assert changed.status_code in (400, 401, 403), changed.text
    _open(owner, vault)


def test_a_temporary_login_gets_its_own_for_the_password_and_none_for_its_passcode(admin, restore_policy):  # noqa: F811
    admin.put("/settings", json={"temp_passcodes_enabled": True}).raise_for_status()
    vault, file_id, content = _pw_vault_with_file(admin)
    password = "Sup3r-Secret-PW-9!"
    try:
        client, passcode, _name = _mint(admin, vault, one_time=False)
        assert _said(_give(client, vault, password=passcode)) == (401, WRONG, None)
        beside = client.post(f"/vaults/{vault}/receipts", json={"password": None},
                             headers={"X-Vault-Passcode": passcode})
        assert beside.status_code in (401, 422), beside.text
        its, owners = _open(client, vault, password), _open(admin, vault, password)
        got = client.get(f"/vaults/{vault}/files/{file_id}/download", headers={"X-Vault-Receipt": its["open"]})
        assert got.content == content
        assert _files(client, vault, owners["open"]).status_code == 401
        assert _files(admin, vault, its["open"]).status_code == 401
        # It opens no more than the login may do: no renaming, no deleting.
        gone = client.post(f"/vaults/{vault}/files/{file_id}/delete", headers={"X-Vault-Receipt": its["open"]})
        assert gone.status_code == 403, gone.text
    finally:
        admin.delete_vault(vault, vault_password=password)


def test_nothing_to_keep_where_the_password_is_never_remembered(world):
    owner, _, (vault, _), _ = world
    before = _open(owner, vault)["stored"]
    owner.put("/users/me/preferences", json={"never_remember_vault_password": "on"}).raise_for_status()
    got = _open(owner, vault)
    assert (got["stored"], got["stored_seconds"]) == (None, None)
    assert _files(owner, vault, got["open"]).status_code == 200
    assert _said(_give(owner, vault, stored=before)) == (401, REFUSED, "remembered")


@pytest.mark.parametrize("password", ["Κλειδί-Θυρίδας-9!", " A space at each end 9! ", "Long-9! " * 137 + "x"],
                         ids=["greek", "spaces", "1097 characters"])
def test_a_password_of_any_letters_serves_from_making_to_deleting(world, password):
    """Opening the vault, a file put in, the password given again to be changed, and the vault deleted. By SFTP:
    test_sftp_passcode.py. Mutation: the opening takes 1024 characters at most: caught."""
    owner = world[0]
    vault = owner.create_vault(name=unique("any"), password=password)["id"]
    receipt = {"X-Vault-Receipt": _open(owner, vault, password)["open"]}
    owner.post(f"/vaults/{vault}/files", files=[("files", ("plan.txt", b"the plan", "text/plain"))],
               headers=receipt).raise_for_status()
    changed = owner.put(f"/vaults/{vault}/password", json={"current_password": password, "new_password": password})
    assert changed.status_code == 200, changed.text
    wrong = owner.post(f"/vaults/{vault}/delete", json={"password": password[:-1]})
    assert _said(wrong) == (401, WRONG, None)
    assert _said(owner.post(f"/vaults/{vault}/delete", json={})) == (401, REFUSED, None)
    gone = owner.post(f"/vaults/{vault}/delete", json={"password": password})
    assert gone.status_code in (200, 204), gone.text
    assert owner.get(f"/vaults/{vault}").status_code == 404


def test_a_temporary_login_is_made_with_a_password_in_any_letters(admin):
    password, caps = "Κλειδί-Θυρίδας-9!", ["vault.see_info", "vault.see_files", "file.download"]
    vault = admin.create_vault(name=unique("any"), password=password)["id"]
    try:
        for given, status in ((password[:-1], 400), (password, 200)):
            made = admin.post("/auth/temp-credentials", json={
                "validity_minutes": 60, "vault_access_mode": "selected",
                "scope": {"v": 1, "pages": ["vaults"], "caps": [], "vault_caps_default": caps, "temp": {}},
                "selected_vaults": [{"vault_id": vault, "caps": caps, "password": given}]})
            assert made.status_code == status, made.text
    finally:
        admin.delete_vault(vault, vault_password=password)


def test_a_vault_without_a_password_gives_none(world):
    owner = world[0]
    vault = owner.create_vault(name=unique("plain"))
    said = _give(owner, vault["id"], password="anything").json()
    assert said["open"] is None and said["has_password"] is False
    # A page of an earlier version says it is JSON and sends no body.
    gone = owner.post(f"/vaults/{vault['id']}/delete", headers={"Content-Type": "application/json"})
    assert gone.status_code in (200, 204), gone.text
