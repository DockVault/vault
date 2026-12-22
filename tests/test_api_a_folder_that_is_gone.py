"""What the list of a folder answers when the folder is not in the vault (GET /vaults/{id}/files?folder_id=).

It was an empty list, the same as for a folder with nothing in it, so a page showed a folder that somebody else had
deleted as an empty one. It is a 404 with a reason beside its text, and a temporary credential gets the very same answer
for a folder outside what it may see: any other would tell that the folder exists.
"""
import uuid

from conftest import unique
from test_id_scope_enforcement import _file_id, _mkfolder, _scoped_client, _upload

GONE = {"detail": "Folder not found", "reason": "folder_gone"}


def _list(client, vault_id, folder_id):
    return client.get(f"/vaults/{vault_id}/files", params={"folder_id": folder_id})


def test_a_folder_that_is_not_in_the_vault_is_not_an_empty_one(admin, request):
    vault, other = admin.create_vault(), admin.create_vault()
    for v in (vault, other):
        request.addfinalizer(lambda v=v: admin.delete_vault(v["id"]))
    folder = _mkfolder(admin, vault["id"], unique("plans"))
    inner = _mkfolder(admin, vault["id"], unique("old"), parent=folder)
    elsewhere = _mkfolder(admin, other["id"], unique("elsewhere"))

    empty = _list(admin, vault["id"], inner)
    assert empty.status_code == 200 and empty.json() == {"items": []}
    deleted = admin.post(f"/vaults/{vault['id']}/folders/{folder}/delete")
    assert deleted.status_code == 200, deleted.text

    for what in (folder, inner, elsewhere, str(uuid.uuid4()), "not-an-id"):
        answer = _list(admin, vault["id"], what)
        assert (answer.status_code, answer.json()) == (404, GONE), what
    assert _list(admin, other["id"], elsewhere).status_code == 200


def test_a_temporary_credential_cannot_tell_a_folder_it_may_not_see_from_one_that_is_not_there(admin, request):
    vault = admin.create_vault()
    vid = vault["id"]
    request.addfinalizer(lambda: admin.delete_vault(vid))
    way = _mkfolder(admin, vid, unique("way"))                       # on the way down to what it may see
    mine = _mkfolder(admin, vid, unique("mine"), parent=way)
    below = _mkfolder(admin, vid, unique("below"), parent=mine)
    beside = _mkfolder(admin, vid, unique("beside"), parent=way)
    _upload(admin, vid, "secret.txt", folder_id=beside)

    one = _scoped_client(admin, vid, ["vault.see_info", "vault.see_files"], {"folders": [mine], "files": []})
    for what in (way, mine, below):
        assert _list(one, vid, what).status_code == 200, what
    hidden, missing = _list(one, vid, beside), _list(one, vid, str(uuid.uuid4()))
    assert (hidden.status_code, hidden.json()) == (404, GONE)
    assert (missing.status_code, missing.content) == (hidden.status_code, hidden.content)

    # One that may see a single file is led to the folder the file is in, and to no other.
    file_id = _file_id(admin, vid, "secret.txt", folder_id=beside)
    single = _scoped_client(admin, vid, ["vault.see_info", "vault.see_files"], {"folders": [], "files": [file_id]})
    assert [i["id"] for i in _list(single, vid, beside).json()["items"]] == [file_id]
    assert _list(single, vid, mine).status_code == 404
