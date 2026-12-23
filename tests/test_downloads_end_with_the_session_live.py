"""Live: a download that runs on after its account was switched off, or signed out, ends.

A download asked who is signed in once, as it began: a large file to a slow reader went on for as long as it took,
hours after the account was switched off. It asks again about every fifteen seconds now (app/core/live_session.py,
DownloadSession; tests/test_live_session.py holds the clock's part). Each download here is read slowly, about 5 MB a
second, so that it would take far longer than that.
"""
import os
import secrets
import time

import pytest
import requests

from conftest import ApiClient, unique

pytestmark = pytest.mark.integration

BASE = os.environ.get("VAULT_BASE_URL", "http://localhost:8200")
MB = 1024 * 1024
SIZE, PIECE = 320 * MB, 8 * MB


@pytest.fixture
def reader(admin):
    """(an account with a large file of its own, how to end it)."""
    password = "Pw-" + secrets.token_hex(8)
    person = admin.create_user(username=unique("reader"), password=password)
    client = ApiClient(BASE)
    client.login(person["username"], password)
    vault = client.create_vault()["id"]
    at = f"/vaults/{vault}/uploads"
    session = client.post(at, json={"file_name": "large.bin", "total_size": SIZE, "total_chunks": SIZE // PIECE,
                                    "chunk_size": PIECE}).json()["session_id"]
    piece = os.urandom(PIECE)
    for i in range(SIZE // PIECE):
        sent = client.put(f"{at}/{session}/chunks/{i}", data=piece,
                          headers={"Content-Type": "application/octet-stream"})
        assert sent.status_code == 200, sent.text
    done = client.post(f"{at}/{session}/complete")
    assert done.status_code == 200, done.text
    yield client, person, f"/vaults/{vault}/files/{done.json()['id']}/download"
    admin.post(f"/users/{person['id']}/delete")


def _read_slowly(client, path, headers, then):
    """(bytes received, bytes promised, seconds from ``then`` to the end): ``then`` is called two seconds in."""
    got, began, ended_at = 0, time.monotonic(), None
    with client.session.get(BASE + path, headers=headers, stream=True, timeout=60) as r:
        assert r.status_code in (200, 206), r.text
        promised = int(r.headers["content-length"])
        try:
            for piece in r.raw.stream(MB, decode_content=False):
                got += len(piece)
                time.sleep(0.2)
                if ended_at is None and time.monotonic() - began > 2:
                    then()
                    ended_at = time.monotonic()
        except (requests.RequestException, Exception) as cut:  # noqa: BLE001 -- however the client says it is short
            assert "IncompleteRead" in repr(cut) or "Connection" in repr(cut), repr(cut)
    return got, promised, time.monotonic() - ended_at


# The range starts at the second byte: one that asks for the whole file is served as the whole file.
@pytest.mark.parametrize("headers", [{}, {"Range": "bytes=1-"}], ids=["whole", "a byte range"])
@pytest.mark.parametrize("end", ["switched off", "signed out"])
def test_a_download_ends_soon_after_its_session_did(admin, reader, headers, end):
    """Mutation: the session never asked again: the whole file arrives, a minute later, caught."""
    client, person, path = reader

    def then():
        if end == "switched off":
            r = admin.patch(f"/users/{person['id']}", json={"is_active": False})
        else:
            r = client.post("/api/logout")
        assert r.status_code == 200, r.text
    got, promised, seconds = _read_slowly(client, path, headers, then)
    assert promised == (SIZE - 1 if headers else SIZE) and got < promised, "all of it was sent"
    assert seconds < 40, f"it ran on for {seconds:.0f} s"
    # What of the activity log is this download's: the file's id stands in the address.
    action = "file_download_range" if headers else "file_download_completed"
    rows = admin.get("/audit/log", params={"action": action, "limit": 20}).text
    assert "session_ended" in rows and path.split("/files/")[1].split("/")[0] in rows, rows[:500]


def test_a_download_of_a_session_that_stands_goes_on_to_its_end(reader):
    """Longer than the first question of the session takes to come."""
    client, _person, path = reader
    got, promised, _seconds = _read_slowly(client, path, {}, lambda: None)
    assert got == promised == SIZE
