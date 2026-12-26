"""POST /vaults/{vault_id}/files/delete on a running vault: who may delete how many files with one request.

What happens beside other requests is in test_deleting_many_files_pg.py, what the page makes of it in
test_ui_deleting_many_files.py.
"""
import uuid

import pytest

from conftest import unique
from test_id_scope_enforcement import _file_id, _id_denied_count, _id_denied_latest, _mkfolder, _scoped_client, _upload

pytestmark = pytest.mark.integration

CAPS = ["vault.see_info", "vault.see_files", "file.delete"]


@pytest.fixture
def vault(admin):
    """A vault with two folders: three files in the first, two in the second."""
    vid = admin.create_vault(name=unique("many"))["id"]
    folders = [_mkfolder(admin, vid, unique(name)) for name in ("mine", "other")]
    files = []
    for folder, names in zip(folders, (("a.txt", "b.txt", "c.txt"), ("x.txt", "y.txt"))):
        for name in names:
            _upload(admin, vid, name, folder_id=folder)
        files.append([_file_id(admin, vid, name, folder_id=folder) for name in names])
    yield vid, folders, files
    admin.delete_vault(vid)


def _delete(client, vid, ids, **more):
    return client.post(f"/vaults/{vid}/files/delete", json={"ids": ids}, **more)


def _there(admin, vid, folder):
    return {i["id"] for i in admin.get(f"/vaults/{vid}/files", params={"folder_id": folder}).json()["items"]}


def test_files_of_several_folders_go_with_one_request(admin, vault):
    vid, folders, (mine, other) = vault
    nobodys = str(uuid.uuid4())
    answer = _delete(admin, vid, [mine[0], nobodys, *other])
    assert answer.status_code == 200, answer.text
    assert answer.json() == {"deleted": 3, "left": [{"id": nobodys, "reason": "gone"}], "later": []}
    assert _there(admin, vid, folders[0]) == set(mine[1:]) and not _there(admin, vid, folders[1])
    # The vault counts what is left in it.
    assert admin.get(f"/vaults/{vid}").json()["file_count"] == 2


def test_a_credential_for_one_folder_deletes_only_there(admin, vault):
    vid, folders, (mine, other) = vault
    client = _scoped_client(admin, vid, CAPS, {"folders": [folders[0]], "files": []})
    before = _id_denied_count()
    answer = _delete(client, vid, mine[:1])
    assert answer.json() == {"deleted": 1, "left": [], "later": []}
    assert _id_denied_count() == before
    # Two of the other folder's: the same answer as for files that are not there, and one record of the try.
    answer = _delete(client, vid, [other[0], mine[1], other[1]])
    assert answer.json() == {"deleted": 1, "left": [{"id": one, "reason": "gone"} for one in other], "later": []}
    assert _there(admin, vid, folders[1]) == set(other) and _there(admin, vid, folders[0]) == {mine[2]}
    assert _id_denied_count() == before + 1
    assert _id_denied_latest("details->>'target_id'") == other[0]
    assert _id_denied_latest("details->>'file_count'") == "2"
    assert _id_denied_latest("temp_credential_id")


def test_a_credential_that_may_not_delete_deletes_nothing(admin, vault):
    vid, folders, (mine, _) = vault
    client = _scoped_client(admin, vid, CAPS[:2], None)
    assert _delete(client, vid, mine).status_code == 403
    assert _there(admin, vid, folders[0]) == set(mine)


def test_a_stranger_and_nobody_delete_nothing(admin, vault):
    vid, folders, (mine, _) = vault
    stranger = admin.create_user(role="user")
    client = admin.clone_anonymous()
    try:
        assert _delete(client, vid, mine).status_code in (401, 403)
        client.login(stranger["_username"], stranger["_password"])
        assert _delete(client, vid, mine).status_code in (403, 404)
        assert _there(admin, vid, folders[0]) == set(mine)
    finally:
        admin.delete_user(stranger["id"])


def test_a_vaults_password_is_asked_for_once(admin):
    vault = admin.create_vault(name=unique("many"), password="Many-Files-2026!")
    vid = vault["id"]
    key = {"X-Vault-Password": "Many-Files-2026!"}
    try:
        for name in ("a.txt", "b.txt"):
            admin.post(f"/vaults/{vid}/files", files=[("files", (name, b"x", "text/plain"))],
                       headers=key).raise_for_status()
        ids = [i["id"] for i in admin.get(f"/vaults/{vid}/files", headers=key).json()["items"]]
        assert len(ids) == 2
        for headers in ({}, {"X-Vault-Password": "not this one"}):
            assert _delete(admin, vid, ids, headers=headers).status_code in (401, 403)
        assert len(admin.get(f"/vaults/{vid}/files", headers=key).json()["items"]) == 2
        assert _delete(admin, vid, ids, headers=key).json()["deleted"] == 2
    finally:
        admin.delete_vault(vid)


@pytest.mark.parametrize("ids", [[], ["not an id"], [str(uuid.uuid4()) for _ in range(501)]],
                         ids=["none", "no id", "too many"])
def test_what_is_no_list_of_up_to_500_files_is_refused(admin, vault, ids):
    assert _delete(admin, vault[0], ids).status_code == 422
