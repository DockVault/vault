"""API, against a running vault: a file the browser carries between vaults of which one is zero-knowledge, asked of the
server directly (POST /vaults/{id}/files/{id}/carry and .../carried, app/core/carried_files.py, and the download route
that its pieces are read by).
"""
import time

import pytest

from conftest import ApiClient, create_zk_vault, unique, zk_chunked_upload
from test_api_share_authz import _claim, _enable_sharing, _make_share, _tag

DEK = b"k" * 32
SIZE = 64
FULL = ["vault.see_files", "file.download", "file.upload", "file.delete"]
PIECE = {"X-Carried-File": "1"}


@pytest.fixture
def w(admin):
    """Somebody who is no administrator, with an ordinary and a zero-knowledge vault, a file of 64 bytes in each."""
    before = admin.get("/settings").json().get("zero_knowledge_enabled")
    admin.put("/settings", json={"zero_knowledge_enabled": True}).raise_for_status()
    person, client = admin.create_user(role="user"), ApiClient()
    client.login(person["_username"], person["_password"])
    world = type("World", (), {})()
    world.client = client
    world.plain, world.sealed = client.create_vault(name=unique("plain"))["id"], create_zk_vault(client)["id"]
    try:
        stored = client.post(f"/vaults/{world.plain}/files", files=[("files", ("a.txt", b"x" * SIZE))])
        stored.raise_for_status()
        world.file = stored.json()["files"][0]["id"]
        world.secret = zk_chunked_upload(client, world.sealed, "s.txt", b"s" * 28 + b"y" * SIZE, DEK)
        yield world
    finally:
        for vault in (world.plain, world.sealed):
            client.delete_vault(vault)
        admin.delete_user(person["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": before}).raise_for_status()


def _carry(client, vault, file, dest, action="copy"):
    return client.post(f"/vaults/{vault}/files/{file}/carry", json={"dest_vault_id": dest, "action": action})


def _carried(client, vault, file, dest, copy, action="copy"):
    return client.post(f"/vaults/{vault}/files/{file}/carried", json={
        "dest_vault_id": dest, "action": action, "new_file_id": copy, "size": SIZE, "name_mark": "any"})


def _read(client, vault, file, headers, pieces=4):
    each = SIZE // pieces
    for n in range(pieces):
        got = client.get(f"/vaults/{vault}/files/{file}/download",
                         headers={**headers, "Range": f"bytes={n * each}-{(n + 1) * each - 1}"})
        assert got.status_code == 206 and len(got.content) == each, got.text


def _rows(admin, file):
    """What the activity has of the reading of ``file``, oldest first."""
    time.sleep(0.5)                                     # a piece's row is written once its last byte has gone
    said = admin.get("/activity/events", params={"q": file, "category": "files", "limit": 100})
    said.raise_for_status()
    return [row["action"] for row in reversed(said.json()["events"]) if row["action"].startswith("file_download")]


def test_the_pieces_of_a_carried_file_are_one_row_and_no_download_goes_unrecorded_by_saying_so(admin, w):
    """Mutations: every piece recorded; a request believed that only says that it is a piece: caught."""
    _read(w.client, w.plain, w.file, PIECE, pieces=2)                   # nobody asked to carry it
    unasked = ["file_download", "file_download_range"] * 2
    assert _rows(admin, w.file) == unasked
    assert _carry(w.client, w.plain, w.file, w.sealed).status_code == 200
    _read(w.client, w.plain, w.file, PIECE)
    assert w.client.get(f"/vaults/{w.plain}/files/{w.file}/download", headers=PIECE).status_code == 200
    assert _rows(admin, w.file) == unasked + ["file_download"]
    # An ordinary download beside it is recorded as ever.
    assert w.client.get(f"/vaults/{w.plain}/files/{w.file}/download").status_code == 200
    assert _rows(admin, w.file) == unasked + ["file_download"] * 2 + ["file_download_completed"]


def test_somebody_elses_carrying_covers_no_other_persons_download(admin, w):
    """Mutation: whose row it is not looked at: caught."""
    assert _carry(w.client, w.plain, w.file, w.sealed).status_code == 200
    person, other = admin.create_user(role="user"), ApiClient()
    try:
        w.client.post(f"/vaults/{w.plain}/permissions",
                      json={"user_id": person["id"], "level": "read"}).raise_for_status()
        other.login(person["_username"], person["_password"])
        _read(other, w.plain, w.file, PIECE, pieces=2)
        assert _rows(admin, w.file) == ["file_download"] + ["file_download", "file_download_range"] * 2
    finally:
        admin.delete_user(person["id"])


def test_a_temporary_login_without_the_right_to_download_carries_nothing(w):
    """At either step. Mutation: that right not asked for at one of them: caught."""
    def login(caps):
        made = w.client.post("/auth/temp-credentials", json={
            "validity_minutes": 60, "vault_access_mode": "selected",
            "scope": {"v": 1, "pages": ["vaults"], "caps": [], "vault_caps_default": [], "temp": {}},
            "selected_vaults": [{"vault_id": w.plain, "caps": caps}, {"vault_id": w.sealed, "caps": FULL}]})
        assert made.status_code == 200, made.text
        client = ApiClient()
        client.login(made.json()["temp_username"], made.json()["credential"])
        return client
    limited = login(["vault.see_files", "file.delete"])
    assert _carry(limited, w.plain, w.file, w.sealed).status_code == 403
    assert _carried(limited, w.plain, w.file, w.sealed, w.secret).status_code == 403
    allowed = login(FULL)
    assert _carry(allowed, w.plain, w.file, w.sealed).status_code == 200
    assert _carried(allowed, w.plain, w.file, w.sealed, w.secret).status_code == 200


@pytest.mark.parametrize("view_only", [False, True])
def test_a_share_is_not_a_way_to_take_a_file_to_another_vault(admin, w, view_only):
    """Whoever has it read, or may only look at it. Mutation: a share let in as for a download: caught."""
    _enable_sharing(admin, True)
    person, other = admin.create_user(role="user"), ApiClient()
    other.login(person["_username"], person["_password"])
    own = create_zk_vault(other)["id"]
    try:
        _claim(other, _make_share(w.client, {"id": w.plain}, _tag(admin), person["id"], view_only=view_only))
        assert other.get(f"/vaults/{w.plain}/files/{w.file}/download").status_code == (403 if view_only else 200)
        for action in ("copy", "move"):
            assert _carry(other, w.plain, w.file, own, action).status_code == 403
            assert _carried(other, w.plain, w.file, own, w.secret, action).status_code == 403
    finally:
        other.delete_vault(own)
        admin.delete_user(person["id"])
