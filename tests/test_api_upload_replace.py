"""Same-name upload policy = REPLACE (web path).

Re-uploading a name overwrites the existing file (one row, new content), using
the safe insert-new-then-delete-old ordering. A scoped upload-only credential
(file.upload without file.delete) cannot replace and is rejected with 409.
"""
import uuid

from conftest import unique


def _upload(client, vault_id, name, content, folder_id=None):
    files = [("files", (name, content, "text/plain"))]
    params = {"folder_id": folder_id} if folder_id else None
    return client.post(f"/vaults/{vault_id}/files", files=files, params=params)


def _list(client, vault_id, folder_id=None):
    params = {"folder_id": folder_id} if folder_id else None
    return client.get(f"/vaults/{vault_id}/files", params=params).json()["items"]


def test_web_upload_same_name_replaces(admin, temp_vault):
    vid = temp_vault["id"]
    name = unique("dup") + ".txt"
    assert _upload(admin, vid, name, b"A-old").status_code == 200
    assert _upload(admin, vid, name, b"B-new").status_code == 200
    same = [it for it in _list(admin, vid) if it["type"] == "file" and it["name"] == name]
    assert len(same) == 1, f"expected exactly one row, got {len(same)}"
    r = admin.get(f"/vaults/{vid}/files/{same[0]['id']}/download")
    assert r.status_code == 200 and r.content == b"B-new"


def test_web_upload_same_name_replaces_in_folder(admin, temp_vault):
    vid = temp_vault["id"]
    fid = admin.post(f"/vaults/{vid}/folders", json={"name": unique("d")}).json()["folder"]["id"]
    name = unique("dup") + ".txt"
    assert _upload(admin, vid, name, b"A", folder_id=fid).status_code == 200
    assert _upload(admin, vid, name, b"B", folder_id=fid).status_code == 200
    same = [it for it in _list(admin, vid, folder_id=fid) if it["type"] == "file" and it["name"] == name]
    assert len(same) == 1


def test_scoped_upload_only_cred_cannot_replace(admin):
    va = admin.create_vault(name=unique("repl"))
    try:
        name = unique("keep") + ".txt"
        assert _upload(admin, va["id"], name, b"original").status_code == 200
        caps = ["vault.see_info", "vault.see_files", "file.upload"]  # no file.delete
        scope = {"v": 1, "pages": ["vaults"], "caps": [], "vault_caps_default": caps,
                 "temp": {"view": False, "create": False, "invalidate": False, "clear": False, "delegate": False}}
        body = admin.post("/auth/temp-credentials", json={
            "validity_minutes": 60, "scope": scope, "vault_access_mode": "selected",
            "selected_vaults": [{"vault_id": va["id"], "caps": caps}]}).json()
        c = admin.clone_anonymous()
        c.login(body["temp_username"], body["credential"])
        # replacing the existing file is denied (no clobber without file.delete)
        assert _upload(c, va["id"], name, b"clobber").status_code == 409
        # creating a brand-new file is still allowed
        assert _upload(c, va["id"], unique("new") + ".txt", b"created").status_code == 200
        # the original is intact
        keep = [it for it in _list(admin, va["id"]) if it["name"] == name]
        assert len(keep) == 1
        assert admin.get(f"/vaults/{va['id']}/files/{keep[0]['id']}/download").content == b"original"
    finally:
        admin.delete_vault(va["id"])


# --- An upload that says which file it may replace, against a running vault. The server's step at every point of it:
# test_replacing_a_file_pg.py; two people in two browsers: test_ui_replacing_a_file.py.

def _sent(client, vid, name, content, **said):
    """An upload with every byte on the server and nothing stored yet: its session."""
    opened = client.post(f"/vaults/{vid}/uploads", json={
        "file_name": name, "total_size": len(content), "total_chunks": 1, "chunk_size": len(content),
        "mime_type": "text/plain", **said})
    assert opened.status_code == 200, opened.text
    sid = opened.json()["session_id"]
    chunk = client.put(f"/vaults/{vid}/uploads/{sid}/chunks/0", data=content,
                       headers={"Content-Type": "application/octet-stream"})
    assert chunk.status_code == 200, chunk.text
    return sid


def _the_file(client, vid, name):
    [found] = [i for i in _list(client, vid) if i["type"] == "file" and i["name"] == name and not i.get("in_progress")]
    return found["id"], client.get(f"/vaults/{vid}/files/{found['id']}/download").content


def test_a_name_that_is_taken_is_refused_with_what_stands_there(admin, temp_vault):
    vid, name = temp_vault["id"], unique("plan") + ".txt"
    assert _upload(admin, vid, name, b"the old one").status_code == 200
    old, _ = _the_file(admin, vid, name)
    sid = _sent(admin, vid, name, b"the new one")
    finish = f"/vaults/{vid}/uploads/{sid}/complete"
    for told in ([], [str(uuid.uuid4())]):
        refused = admin.post(finish, json={"replaces": told})
        assert refused.status_code == 409, refused.text
        said = refused.json()
        assert said["reason"] == "name_taken" and said["can_replace"] is True, said
        assert [(f["id"], f["size"]) for f in said["standing"]] == [(old, 11)], said
        assert _the_file(admin, vid, name) == (old, b"the old one")
    # The bytes are there still: said again, it is stored, and the old one is replaced by it.
    assert admin.post(finish, json={"replaces": [old]}).status_code == 200
    new, content = _the_file(admin, vid, name)
    assert new != old and content == b"the new one"


def test_several_files_at_once_say_which_were_stored(admin, temp_vault):
    vid, first, second = temp_vault["id"], unique("first") + ".txt", unique("second") + ".txt"
    assert _upload(admin, vid, second, b"the old one").status_code == 200
    refused = admin.post(f"/vaults/{vid}/files", params={"replaces": "none"},
                         files=[("files", (n, b"new", "text/plain")) for n in (first, second)])
    assert refused.status_code == 409, refused.text
    said = refused.json()
    assert "the files before it were" in said["detail"] and [f["name"] for f in said["files"]] == [first], said
    assert _the_file(admin, vid, first)[1] == b"new" and _the_file(admin, vid, second)[1] == b"the old one"


def test_an_upload_by_somebody_who_lost_the_right_to_write_is_refused_at_its_end(
        admin, temp_vault, temp_user, temp_user_client):
    vid, name = temp_vault["id"], unique("plan") + ".txt"
    assert _upload(admin, vid, name, b"the old one").status_code == 200
    old, _ = _the_file(admin, vid, name)

    def level(which):
        given = admin.post(f"/vaults/{vid}/permissions", json={"user_id": temp_user["id"], "level": which})
        assert given.status_code in (200, 201), given.text

    level("delete")
    sid = _sent(temp_user_client, vid, name, b"theirs")
    finish = f"/vaults/{vid}/uploads/{sid}/complete"
    assert temp_user_client.post(finish, json={"replaces": []}).status_code == 409        # the question stands
    level("read")
    # Under a free name, where nothing else could refuse it; and over the file the question was about.
    refused = temp_user_client.post(finish, json={"replaces": [], "new_name": {"file_name": unique("other") + ".txt"}})
    assert refused.status_code == 403, refused.text
    for said in ({"replaces": [old]}, {"replaces": []}, {}):
        refused = temp_user_client.post(finish, json=said)
        assert refused.status_code in (403, 409), (said, refused.text)
    assert [i["name"] for i in _list(admin, vid) if i["type"] == "file" and not i.get("in_progress")] == [name]
    assert _the_file(admin, vid, name) == (old, b"the old one")
    # Allowed to write again, but not to delete: the name is taken, and no word gets the old file replaced.
    level("write")
    refused = temp_user_client.post(finish, json={"replaces": [old], "new_name": {"file_name": name}})
    assert refused.status_code == 409 and "lack permission to replace it" in refused.json()["detail"], refused.text
    assert _the_file(admin, vid, name) == (old, b"the old one")
