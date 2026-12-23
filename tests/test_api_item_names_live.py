"""Live: a name the web takes is a name everywhere (app/core/item_names.py), through a running vault and its SFTP.

A file named with ``: ? * < > | " \\``, uploaded on the web, was lost when a program replaced it over SFTP: rclone and
others write a temporary file, remove the old one and rename the new one onto its name, and the rename was refused.
The first test does that by hand, both ways a program can; tests/test_item_names.py holds the rule offline.
"""
import io
import secrets

import pytest

paramiko = pytest.importorskip("paramiko")

from conftest import ADMIN_PASS, ADMIN_USER, unique  # noqa: E402
from test_api_upload_links_collect import _mk_receiver, _upload, receivers_enabled  # noqa: E402,F401
from test_sftp_roundtrip import _web_download, _web_list, _web_upload, sftp_session  # noqa: E402

pytestmark = pytest.mark.sftp

ODD = ["Meeting 10:30.txt", "what?.txt", "a*b.txt", "x<y>z.txt", "one|two.txt", 'the "plan".txt', "back\\slash.txt",
       ".profile", "trailing. ", " leading.txt"]


@pytest.fixture
def place(admin):
    made = admin.create_vault(name=unique("names"))
    yield made
    admin.delete_vault(made["id"])


def _page_upload(admin, vault_id, name, content):
    """An upload as the page makes it, its name in JSON. (The plain route takes a form, in which a program writes a
    quotation mark as %22, by the rule for forms, and the vault keeps what it was sent.)"""
    opened = admin.post(f"/vaults/{vault_id}/uploads", json={
        "file_name": name, "total_size": len(content), "total_chunks": 1, "chunk_size": len(content)})
    assert opened.status_code in (200, 201), opened.text
    at = f"/vaults/{vault_id}/uploads/{opened.json()['session_id']}"
    sent = admin.put(f"{at}/chunks/0", data=content, headers={"Content-Type": "application/octet-stream"})
    assert sent.status_code == 200, sent.text
    done = admin.post(f"{at}/complete")
    assert done.status_code == 200, done.text
    return done.json()["id"]


def _held(admin, vault) -> dict:
    return {it["name"]: _web_download(admin, vault["id"], it["id"]).content for it in _web_list(admin, vault["id"])
            if it.get("type") == "file"}


@pytest.mark.parametrize("way", ["in one step", "removed first"])
def test_a_file_replaced_over_sftp_is_there_afterwards_whatever_its_name(admin, place, way):
    """Mutations: the list of characters a rename refused back: the second way ends with neither file; the one step
    not offered: the first way is refused."""
    at = "/" + place["name"]
    for name in ODD:
        _page_upload(admin, place["id"], name, b"the old text")
    with sftp_session(ADMIN_USER, ADMIN_PASS) as sftp:
        assert sorted(sftp.listdir(at)) == sorted(ODD)
        for name in ODD:
            sftp.putfo(io.BytesIO(b"new: " + name.encode()), f"{at}/{name}.partial", confirm=False)
            if way == "removed first":
                sftp.remove(f"{at}/{name}")
                sftp.rename(f"{at}/{name}.partial", f"{at}/{name}")
            else:
                sftp.posix_rename(f"{at}/{name}.partial", f"{at}/{name}")
    assert _held(admin, place) == {name: b"new: " + name.encode() for name in ODD}


def test_a_plain_rename_onto_a_name_that_is_taken_keeps_both_and_says_why(admin, place):
    at = "/" + place["name"]
    _web_upload(admin, place["id"], "a:b.txt", b"the old text")
    _web_upload(admin, place["id"], "new.txt", b"new")
    with sftp_session(ADMIN_USER, ADMIN_PASS) as sftp:
        with pytest.raises(IOError, match="already exists in this location"):
            sftp.rename(f"{at}/new.txt", f"{at}/a:b.txt")
    assert _held(admin, place) == {"a:b.txt": b"the old text", "new.txt": b"new"}


def test_a_folder_made_over_sftp_is_found_again_under_its_name(admin, place):
    """Mutation: the names of new folders cleaned as before: .conf d:1 became conf d:1, and nothing could be put
    into it."""
    at = "/" + place["name"]
    with sftp_session(ADMIN_USER, ADMIN_PASS) as sftp:
        sftp.mkdir(f"{at}/.conf d:1")
        sftp.putfo(io.BytesIO(b"inside"), f"{at}/.conf d:1/a?.txt", confirm=False)
        assert sftp.listdir(at) == [".conf d:1"] and sftp.listdir(f"{at}/.conf d:1") == ["a?.txt"]


def test_every_way_in_and_the_web_rename_take_the_same_names(admin, place, receivers_enabled):  # noqa: F811
    """The plain upload, the pieced one, an upload link and a rename on the web."""
    vid = place["id"]
    first = _web_upload(admin, vid, "one: a?.txt", b"1")
    _page_upload(admin, vid, "two: b?.txt", b"2")
    renamed = admin.put(f"/vaults/{vid}/files/{first}/rename", json={"new_name": '"one" <a>|*.txt'})
    assert renamed.status_code == 200, renamed.text
    assert _held(admin, place) == {'"one" <a>|*.txt': b"1", "two: b?.txt": b"2"}
    refused = admin.put(f"/vaults/{vid}/files/{first}/rename", json={"new_name": "a/b"})
    assert refused.status_code == 400 and refused.json()["detail"] == 'A name cannot contain "/".', refused.text
    link = _mk_receiver(admin)
    assert _upload(admin.clone_anonymous(), link["token"], "three: c?.txt", b"3").status_code == 200
    assert _held(admin, {"id": link["vault_id"]}) == {"three: c?.txt": b"3"}
    admin.post(f"/receivers/{link['id']}/revoke")


def test_a_member_who_may_not_delete_replaces_nothing_over_sftp(admin, place):
    """Mutation: the right to delete not asked at the one step: caught."""
    password = "Pw-" + secrets.token_hex(8)
    user = admin.create_user(password=password)
    try:
        given = admin.post(f"/vaults/{place['id']}/permissions", json={"user_id": user["id"], "level": "write"})
        assert given.status_code in (200, 201), given.text
        _web_upload(admin, place["id"], "a:b.txt", b"the old text")
        at = "/" + place["name"]
        with sftp_session(user["username"], password) as sftp:
            sftp.putfo(io.BytesIO(b"new"), f"{at}/a:b.txt.partial", confirm=False)
            with pytest.raises(IOError):
                sftp.posix_rename(f"{at}/a:b.txt.partial", f"{at}/a:b.txt")
        assert _held(admin, place) == {"a:b.txt": b"the old text", "a:b.txt.partial": b"new"}
    finally:
        admin.delete_user(user["id"])
