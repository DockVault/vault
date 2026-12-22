"""Profile photos over HTTP, on the running vault: a person adds and removes their own, sees another's only through the
version given beside the name, a temporary credential gets nothing, and an administrator's removal is recorded.
tests/test_profile_photos.py holds each rule offline."""
import struct
import zlib

import pytest
import requests

from conftest import ADMIN_SURFACE_URL, BASE_URL, ApiClient, unique

pytestmark = pytest.mark.integration


def picture(red, green, blue):
    """A 256 by 256 PNG of one colour, as a browser sends one."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = (b"\0" + bytes([red, green, blue]) * 256) * 256
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 256, 256, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def send_photo(client, png):
    return client.put("/account/photo", data=png, headers={"Content-Type": "image/png"})


@pytest.fixture
def people(admin):
    made = []

    def make(name):
        user = admin.create_user(username=unique(name))
        made.append(user)
        client = ApiClient(BASE_URL)
        client.login(user["_username"], user["_password"])
        return user, client
    yield make
    for user in made:
        try:
            admin.delete_user(user["id"])
        except Exception:  # noqa: BLE001
            pass


def test_a_photo_from_adding_it_to_an_administrators_removal(admin, people):
    ada, ada_c = people("ada")
    bob, bob_c = people("bob")
    put = send_photo(ada_c, picture(10, 90, 200))
    assert put.status_code == 200, put.text
    version = put.json()["photo"]
    # Beside the name in a conversation, and by that version only.
    conv = bob_c.post("/chat/conversations", json={"people": [ada["id"]]}).json()["conversation"]
    assert {p["id"]: p.get("photo") for p in conv["members"]} == {ada["id"]: version, bob["id"]: None}
    got = bob_c.get(f"/people/{ada['id']}/photo/{version}")
    assert got.status_code == 200 and got.content.startswith(b"\x89PNG") and len(got.content) <= 100 * 1024
    assert got.headers["Content-Type"] == "image/png" and got.headers["X-Content-Type-Options"] == "nosniff"
    assert got.headers["Cache-Control"] == "private, max-age=86400"
    # What a browser kept is asked for, after a day, with its ETag: 304 and no picture while the answer is still yes.
    kept = {"If-None-Match": got.headers["ETag"]}
    again = bob_c.get(f"/people/{ada['id']}/photo/{version}", headers=kept)
    assert again.status_code == 304 and again.content == b""
    assert again.headers["Cache-Control"] == "private, max-age=86400"
    assert got.headers["Content-Security-Policy"] == "default-src 'none'; frame-ancestors 'none'; sandbox"
    assert bob_c.get(f"/people/{ada['id']}/photo/{'0' * 32}").status_code == 404
    signed_out = requests.get(f"{BASE_URL}/people/{ada['id']}/photo/{version}", headers=kept, timeout=15)
    assert signed_out.status_code in (401, 403)
    # Where the administration has an address of its own, the web address does not have the route.
    assert bob_c.delete(f"/users/{ada['id']}/photo").status_code == (404 if ADMIN_SURFACE_URL else 403)

    assert admin.delete(f"/users/{ada['id']}/photo").status_code == 200
    assert bob_c.get(f"/people/{ada['id']}/photo/{version}").status_code == 404
    assert bob_c.get(f"/people/{ada['id']}/photo/{version}", headers=kept).status_code == 404
    assert ada_c.get("/account/photo").json()["photo"] is None


def test_a_file_that_is_no_photo_is_refused_over_http(people):
    _ada, ada_c = people("ada")
    assert send_photo(ada_c, b"GIF89a" + bytes(100)).status_code == 400
    assert send_photo(ada_c, picture(1, 2, 3) + b"PK\x03\x04").status_code == 400
    assert send_photo(ada_c, bytes(300 * 1024)).status_code == 413
    assert ada_c.get("/account/photo").json()["photo"] is None


def test_a_temporary_credential_is_given_no_photo(admin, people):
    ada, ada_c = people("ada")
    version = send_photo(ada_c, picture(1, 90, 3)).json()["photo"]
    made = ada_c.post("/auth/temp-credentials", json={"validity_minutes": 30})
    if made.status_code == 403:
        pytest.skip("this deployment makes no temporary credentials")
    temp = ApiClient(BASE_URL)
    temp.login(made.json()["temp_username"], made.json()["credential"])
    assert temp.get("/account/photo").status_code == 403
    assert send_photo(temp, picture(9, 9, 9)).status_code == 403
    assert temp.get(f"/people/{ada['id']}/photo/{version}").status_code == 404
