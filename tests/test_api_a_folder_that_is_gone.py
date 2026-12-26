"""What the list of a folder answers when the folder is not in the vault (GET /vaults/{id}/files?folder_id=).

It was an empty list, the same as for a folder with nothing in it, so a page showed a folder that somebody else had
deleted as an empty one. It is a 404 with a reason beside its text, and a temporary credential gets the very same answer
for a folder outside what it may see: any other would tell that the folder exists. Every other route that takes a folder
answers such a credential the same for both as well (tests/test_a_hidden_folder_and_a_missing_one.py: without a server).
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


def test_folders_too_deep_and_a_parent_that_is_no_id_are_refused_in_words(admin, request):
    vault = admin.create_vault()
    request.addfinalizer(lambda: admin.delete_vault(vault["id"]))
    inner = None
    for level in range(65):
        inner = _mkfolder(admin, vault["id"], f"level {level + 1}", parent=inner)
    for parent, words in ((inner, "Folders can be at most 65 deep, one inside the other."),
                          ("not-an-id", "parent_folder_id must be a UUID")):
        answer = admin.post(f"/vaults/{vault['id']}/folders", json={"name": "one more", "parent_folder_id": parent})
        assert (answer.status_code, answer.json()["detail"]) == (400, words)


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


def test_no_other_route_tells_such_a_credential_either(admin, request):
    """An upload in parts, a move and a copy answered 404 for a folder that is not there and 403 for a hidden one, and
    the others said the refusal in other words."""
    vault, other = admin.create_vault(), admin.create_vault()
    vid = vault["id"]
    for v in (vault, other):
        request.addfinalizer(lambda v=v: admin.delete_vault(v["id"]))
    mine = _mkfolder(admin, vid, unique("mine"))
    inner = _mkfolder(admin, vid, unique("inner"), parent=mine)
    beside = _mkfolder(admin, vid, unique("beside"))
    elsewhere = _mkfolder(admin, other["id"], unique("elsewhere"))
    _upload(admin, vid, "a.txt", folder_id=mine)
    a = _file_id(admin, vid, "a.txt", folder_id=mine)
    one = _scoped_client(admin, vid, ["vault.see_info", "vault.see_files", "file.download", "file.upload",
                                      "file.delete", "file.rename", "folder.create", "folder.delete"],
                         {"folders": [mine], "files": []})

    def goes(where, into):
        return {"dest_vault_id": vid, where: into}
    calls = {
        "upload": lambda f: one.post(f"/vaults/{vid}/files", params={"folder_id": f},
                                     files=[("files", (unique("n") + ".txt", b"abc", "text/plain"))]),
        "upload in parts": lambda f: one.post(f"/vaults/{vid}/uploads", json={
            "file_name": unique("p") + ".txt", "total_size": 3, "total_chunks": 1, "folder_id": f}),
        "new folder": lambda f: one.post(f"/vaults/{vid}/folders", json={"name": unique("s"), "parent_folder_id": f}),
        "delete": lambda f: one.post(f"/vaults/{vid}/folders/{f}/delete"),
        "rename": lambda f: one.put(f"/vaults/{vid}/files/{f}/rename", json={"new_name": unique("r")}),
        "move": lambda f: one.post(f"/vaults/{vid}/folders/{f}/move", json=goes("dest_parent_folder_id", mine)),
        "copy": lambda f: one.post(f"/vaults/{vid}/folders/{f}/copy", json=goes("dest_parent_folder_id", mine)),
        "move into": lambda f: one.post(f"/vaults/{vid}/folders/{inner}/move", json=goes("dest_parent_folder_id", f)),
        "copy into": lambda f: one.post(f"/vaults/{vid}/folders/{inner}/copy", json=goes("dest_parent_folder_id", f)),
        "move a file into": lambda f: one.post(f"/vaults/{vid}/files/{a}/move", json=goes("dest_folder_id", f)),
        "copy a file into": lambda f: one.post(f"/vaults/{vid}/files/{a}/copy", json=goes("dest_folder_id", f)),
    }
    for name, call in calls.items():
        hidden = call(beside)
        assert hidden.status_code == 403, (name, hidden.text)
        for what in (str(uuid.uuid4()), elsewhere):
            answer = call(what)
            assert (answer.status_code, answer.content) == (403, hidden.content), (name, answer.text)


def test_who_is_not_limited_to_a_folder_is_told_that_it_is_not_there(admin, request):
    """As before: 404, and 409 where a file was to go in."""
    vid = admin.create_vault()["id"]
    request.addfinalizer(lambda: admin.delete_vault(vid))
    into = {"dest_vault_id": vid, "dest_parent_folder_id": _mkfolder(admin, vid, unique("mine"))}
    gone = str(uuid.uuid4())
    for status, answer in (
            (404, admin.post(f"/vaults/{vid}/folders/{gone}/move", json=into)),
            (404, admin.post(f"/vaults/{vid}/folders/{gone}/copy", json=into)),
            (409, admin.post(f"/vaults/{vid}/uploads", json={"file_name": "p.txt", "total_size": 3,
                                                             "total_chunks": 1, "folder_id": gone}))):
        assert answer.status_code == status, answer.text
