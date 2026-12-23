"""An upload whose folder is gone, on a running stack: whole, in parts, with a temporary credential, through an upload
link and over SFTP.

A folder can be deleted, or be in another vault, by the time a file for it arrives. An upload in parts then stored its
file at the top of the vault, and where a file of that name stood there it took its place, somebody else's too. Every
way now stores nothing and replaces nothing. The web ones answer 409 with a sentence and a reason a page can act on.
"""
import os
import subprocess
import uuid

import pytest

from conftest import BASE_URL, ApiClient, unique
from test_api_receivers import _mk_receiver, receivers_enabled  # noqa: F401 -- a fixture of this module too
from test_api_upload_links_collect import _upload as _send_through_a_link
from test_id_scope_enforcement import _file_id, _mkfolder, _scoped_client, _upload

SAID = ("The folder this file was going into was deleted or moved before the file was stored. "
        "Nothing has been stored.")
GONE = {"reason": "folder_gone", "detail": SAID}
NAME = "report.txt"
KEPT = b"the file at the top, of somebody else"


@pytest.fixture
def vault(admin):
    """A vault with a file at its top that has the name every upload here uses."""
    made = admin.create_vault(name=unique("gone"))
    _upload(admin, made["id"], NAME, content=KEPT)
    yield made["id"]
    admin.delete_vault(made["id"])


def _begin(client, vault_id, folder_id, content=b"new"):
    return client.post(f"/vaults/{vault_id}/uploads", json={
        "file_name": NAME, "total_size": len(content), "total_chunks": 1, "chunk_size": 1024 * 1024,
        "folder_id": folder_id})


def _delete(admin, vault_id, folder_id):
    answer = admin.post(f"/vaults/{vault_id}/folders/{folder_id}/delete")
    assert answer.status_code == 200, answer.text


def _blobs(vault_id):
    container = os.environ.get("VAULT_API_CONTAINER", "vault-api")
    out = subprocess.run(["docker", "exec", container, "sh", "-c", f"find /app/storage/{vault_id} -type f | wc -l"],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return int(out.stdout.strip())


def _nothing_happened(admin, vault_id):
    """The vault holds the one file it held, with the bytes and the versions it had."""
    items = admin.get(f"/vaults/{vault_id}/files").json()["items"]
    assert [i["name"] for i in items if i["type"] == "file"] == [NAME], items
    kept = _file_id(admin, vault_id, NAME)
    assert admin.get(f"/vaults/{vault_id}/files/{kept}/download").content == KEPT
    assert _blobs(vault_id) == 1, "the file that was refused is still on the disk"


def test_the_last_request_of_an_upload_in_parts(admin, vault):
    folder = _mkfolder(admin, vault, unique("going"))
    begun = _begin(admin, vault, folder)
    assert begun.status_code in (200, 201), begun.text
    session = begun.json()["session_id"]
    sent = admin.put(f"/vaults/{vault}/uploads/{session}/chunks/0", data=b"new")
    assert sent.status_code == 200, sent.text
    _delete(admin, vault, folder)

    done = admin.post(f"/vaults/{vault}/uploads/{session}/complete")
    assert (done.status_code, done.json()) == (409, GONE)
    _nothing_happened(admin, vault)
    assert admin.get(f"/vaults/{vault}/uploads").json() == [], "the upload is over: it would be offered again"
    again = admin.post(f"/vaults/{vault}/uploads/{session}/complete")
    assert again.status_code == 404, again.text


def test_the_first_request_of_an_upload_in_parts(admin, vault, request):
    other = admin.create_vault()["id"]
    request.addfinalizer(lambda: admin.delete_vault(other))
    elsewhere = _mkfolder(admin, other, unique("elsewhere"))
    gone = _mkfolder(admin, vault, unique("going"))
    _delete(admin, vault, gone)
    for folder in (gone, elsewhere, str(uuid.uuid4())):
        begun = _begin(admin, vault, folder)
        assert (begun.status_code, begun.json()) == (409, GONE), folder
    assert _begin(admin, vault, "not-an-id").status_code == 400
    assert admin.get(f"/vaults/{vault}/uploads").json() == []
    assert _begin(admin, other, elsewhere).status_code in (200, 201), "a folder that is there"


def test_a_whole_file(admin, vault, request):
    other = admin.create_vault()["id"]
    request.addfinalizer(lambda: admin.delete_vault(other))
    elsewhere = _mkfolder(admin, other, unique("elsewhere"))
    gone = _mkfolder(admin, vault, unique("going"))
    _delete(admin, vault, gone)
    for folder in (gone, elsewhere, str(uuid.uuid4())):
        answer = admin.post(f"/vaults/{vault}/files", params={"folder_id": folder},
                            files=[("files", (NAME, b"new", "text/plain"))])
        assert (answer.status_code, answer.json()) == (409, GONE), folder
    _nothing_happened(admin, vault)
    listed = admin.get(f"/vaults/{other}/files", params={"folder_id": elsewhere}).json()["items"]
    assert listed == [], "it went into the other vault's folder"


def test_a_temporary_credential_does_not_learn_that_a_folder_outside_its_scope_is_gone(admin, vault):
    mine = _mkfolder(admin, vault, unique("mine"))
    hidden = _mkfolder(admin, vault, unique("hidden"))
    one = _scoped_client(admin, vault, ["vault.see_info", "vault.see_files", "file.upload"],
                         {"folders": [mine], "files": []})
    assert _begin(one, vault, mine).status_code in (200, 201)

    def whole(folder):
        return one.post(f"/vaults/{vault}/files", params={"folder_id": folder},
                        files=[("files", (NAME, b"new", "text/plain"))])

    for send in (lambda folder: _begin(one, vault, folder), whole):
        there, nowhere = send(hidden), send(str(uuid.uuid4()))
        assert (there.status_code, nowhere.status_code) == (403, 403), (there.text, nowhere.text)
        assert "folder_gone" not in nowhere.text
    _nothing_happened(admin, vault)


def test_an_upload_whose_vault_is_deleted_hears_which_thing_is_gone(admin, request):
    """A page shows the sentence, and offers to go on with the upload unless the answer says that nothing can. A person
    who may not see a vault is not told whether it is there."""
    made = admin.create_vault(name=unique("going"))["id"]
    other = admin.create_vault(name=unique("other"))["id"]
    request.addfinalizer(lambda: admin.delete_vault(other))
    begun = _begin(admin, made, None)
    assert begun.status_code in (200, 201), begun.text
    session = begun.json()["session_id"]
    admin.delete_vault(made)
    said = {"reason": "vault_gone", "detail": "Vault not found. It may have been deleted."}
    piece = admin.put(f"/vaults/{made}/uploads/{session}/chunks/0", data=b"new",
                      headers={"Content-Type": "application/octet-stream"})
    for answer in (piece, _begin(admin, made, None)):
        assert (answer.status_code, answer.json()) == (404, said), answer.request.url
    person = admin.create_user()
    request.addfinalizer(lambda: admin.delete_user(person["id"]))
    theirs = ApiClient(BASE_URL)
    theirs.login(person["_username"], person["_password"])
    refused = _begin(theirs, other, None)
    assert refused.status_code == 403 and "reason" not in refused.json(), refused.text


def test_an_upload_link_keeps_to_the_top_of_its_own_vault(admin, receivers_enabled):  # noqa: F811
    """A link has no folder to lose: it names none, and a sender cannot."""
    link = _mk_receiver(admin, label=unique("Drop"))
    folder = _mkfolder(admin, link["vault_id"], unique("sorted"))
    anon = admin.clone_anonymous()
    named = anon.post(f"/receivers/{link['token']}/upload-session", json={
        "filename": "a.txt", "total_size": 1, "total_chunks": 1, "folder_id": folder})
    assert named.status_code in (200, 422), named.text
    assert _send_through_a_link(anon, link["token"], "b.txt", b"b").status_code == 200
    top = admin.get(f"/vaults/{link['vault_id']}/files").json()["items"]
    assert [i["name"] for i in top if i["type"] == "file"] == ["b.txt"]
    assert admin.get(f"/vaults/{link['vault_id']}/files", params={"folder_id": folder}).json()["items"] == []


@pytest.mark.sftp
@pytest.mark.parametrize("size", [40, 3 * 1024 * 1024], ids=["short", "longer"])
def test_a_put_over_sftp(admin, vault, size):
    """The folder goes while the file is being written: the protocol has no answer to a file's end, so what counts is
    that nothing is stored and nothing is replaced."""
    from test_sftp_roundtrip import ADMIN_PASS, ADMIN_USER, sftp_session
    if not ADMIN_PASS:
        pytest.skip("No admin password")
    name = unique("going")
    folder = _mkfolder(admin, vault, name)
    title = next(v["name"] for v in admin.get("/vaults").json() if v["id"] == vault)
    with sftp_session(ADMIN_USER, ADMIN_PASS) as sftp:
        put = sftp.open(f"/{title}/{name}/{NAME}", "wb")
        put.write(b"n" * size)
        put.flush()
        _delete(admin, vault, folder)
        try:
            put.write(b"the end")
            put.close()
        except OSError:
            pass                    # it may say so at a write; at the close it cannot
        assert NAME in sftp.listdir(f"/{title}")
        assert name not in sftp.listdir(f"/{title}")
    _nothing_happened(admin, vault)
