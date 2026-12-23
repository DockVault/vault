"""Live: a download that runs on after its account was switched off, or signed out, ends, and one whose session was
renewed ("Stay signed in") goes on.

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
    """(someone signed in, their account, the download of a large file they may read). The vault is the
    administrator's: an account that owns one cannot be deleted."""
    password = "Pw-" + secrets.token_hex(8)
    person = admin.create_user(username=unique("reader"), password=password)
    vault = admin.create_vault(name=unique("large"))["id"]
    try:
        given = admin.post(f"/vaults/{vault}/permissions", json={"user_id": person["id"], "level": "read"})
        assert given.status_code in (200, 201), given.text
        client = ApiClient(BASE)
        client.login(person["username"], password)
        yield client, {**person, "_given": password}, f"/vaults/{vault}/files/{_large_file(admin, vault)}/download"
    finally:
        gone = admin.delete_vault(vault)            # 320 MB each: left behind, a few of them fill the disk
        admin.post(f"/users/{person['id']}/delete")
        assert gone.status_code == 200, gone.text


def _large_file(client, vault):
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
    return done.json()["id"]


def _read_slowly(client, path, headers, then, renewals=0, every=17):
    """(bytes received, bytes promised, seconds from ``then`` to the end): ``then`` is called two seconds in, or after
    so many renewals of the session, the first two seconds in and one ``every`` so many seconds: longer than the
    download goes between two questions."""
    got, began, ended_at = 0, time.monotonic(), None
    due = [2 + every * i for i in range(renewals)]
    then_at = 2 + every * renewals
    with client.session.get(BASE + path, headers=headers, stream=True, timeout=60) as r:
        assert r.status_code in (200, 206), r.text
        promised = int(r.headers["content-length"])
        try:
            for piece in r.raw.stream(MB, decode_content=False):
                got += len(piece)
                time.sleep(0.2)
                if due and time.monotonic() - began > due[0]:
                    due.pop(0)
                    _stay_signed_in(client)
                if ended_at is None and time.monotonic() - began > then_at:
                    then()
                    ended_at = time.monotonic()
        except (requests.RequestException, Exception) as cut:  # noqa: BLE001 -- however the client says it is short
            assert "IncompleteRead" in repr(cut) or "Connection" in repr(cut), repr(cut)
    return got, promised, time.monotonic() - ended_at


def _entries(answer) -> list:
    return answer if isinstance(answer, list) else answer.get("logs") or answer.get("items") or []


def _stay_signed_in(client):
    renewed = client.post("/auth/session/extend", json={})
    assert renewed.status_code == 200, renewed.text
    old = client.session.headers["Authorization"]
    client.session.headers["Authorization"] = "Bearer " + renewed.json()["access_token"]
    # The token before it opens nothing any more: the renewal ended its session.
    assert requests.get(f"{BASE}/users/me", headers={"Authorization": old}, timeout=15).status_code == 401


# The range starts at the second byte: one that asks for the whole file is served as the whole file.
@pytest.mark.parametrize("headers", [{}, {"Range": "bytes=1-"}], ids=["whole", "a byte range"])
@pytest.mark.parametrize("end", ["switched off", "signed out", "deleted"])
def test_a_download_ends_soon_after_its_session_did(admin, reader, headers, end):
    """Mutations: the session never asked again: the whole file arrives, a minute later; the record of a deleted
    account's download given the account: refused by the database and lost; given nobody: caught."""
    client, person, path = reader

    def then():
        if end == "switched off":
            r = admin.patch(f"/users/{person['id']}", json={"is_active": False})
        elif end == "deleted":
            r = admin.post(f"/users/{person['id']}/delete")
        else:
            r = client.post("/api/logout")
        assert r.status_code == 200, r.text
    got, promised, seconds = _read_slowly(client, path, headers, then)
    assert promised == (SIZE - 1 if headers else SIZE) and got < promised, "all of it was sent"
    assert seconds < 40, f"it ran on for {seconds:.0f} s"
    # What of the activity log is this download's: the file's id stands in the address.
    action = "file_download_range" if headers else "file_download_completed"
    rows = admin.get("/audit/log", params={"action": action, "limit": 20}).json()
    mine = [r for r in _entries(rows) if r["resource_id"] == path.split("/files/")[1].split("/")[0]]
    assert len(mine) == 1 and "session_ended" in str(mine[0]["details"]), str(rows)[:500]
    assert mine[0]["username"] == person["username"], "whose it was"


def test_a_download_of_a_session_that_stands_goes_on_to_its_end(reader):
    """Longer than the first question of the session takes to come."""
    client, _person, path = reader
    got, promised, _seconds = _read_slowly(client, path, {}, lambda: None)
    assert got == promised == SIZE


@pytest.mark.parametrize("headers", [{}, {"Range": "bytes=1-"}], ids=["whole", "a byte range"])
def test_a_download_goes_on_when_the_person_stays_signed_in(reader, headers):
    """Renewed twice while it runs, each time ending the session it was asked with. Mutation: the renewed session not
    followed: cut 15 seconds after the first renewal, caught."""
    client, _person, path = reader
    got, promised, _seconds = _read_slowly(client, path, headers, lambda: None, renewals=2)
    assert got == promised == (SIZE - 1 if headers else SIZE)


@pytest.mark.parametrize("end", ["switched off", "signed out", "password changed"])
def test_a_renewed_session_that_ends_takes_the_download_with_it(admin, reader, end):
    client, person, path = reader

    def then():
        if end == "switched off":
            r = admin.patch(f"/users/{person['id']}", json={"is_active": False})
        elif end == "signed out":
            r = client.post("/api/logout")
        else:
            r = admin.patch(f"/users/{person['id']}", json={"password": "Pw-" + secrets.token_hex(8)})
        assert r.status_code == 200, r.text
    got, promised, seconds = _read_slowly(client, path, {}, then, renewals=2)
    assert promised == SIZE and got < promised, "all of it was sent"
    assert seconds < 40, f"it ran on for {seconds:.0f} s"


def test_a_sign_out_with_the_token_the_download_began_with_ends_it_after_a_renewal(reader):
    """A client that renewed its sign-in and signs out with the token of before: the sign-out ended nothing, and the
    download went on in the renewed session. Mutation: the session in its place not looked for: all of it is sent."""
    client, _person, path = reader
    began_with = client.session.headers["Authorization"]

    def then():
        r = requests.post(f"{BASE}/auth/sign-out", headers={"Authorization": began_with}, json={}, timeout=15)
        assert r.status_code == 200 and r.json()["session_ended"] is True, r.text
        assert client.get("/users/me").status_code == 401, "the renewed session"
    got, promised, seconds = _read_slowly(client, path, {}, then, renewals=2)
    assert promised == SIZE and got < promised, "all of it was sent"
    assert seconds < 40, f"it ran on for {seconds:.0f} s"


def _a_share_for_one_download(admin, person):
    """The path of a large file of the administrator's, shared with the person for one download."""
    from test_api_share_downloads import _claim, _enable_sharing, _make_share, _tag
    _enable_sharing(admin, True)
    vault = admin.create_vault(name=unique("once"))
    path = f"/vaults/{vault['id']}/files/{_large_file(admin, vault['id'])}/download"
    reader = ApiClient(BASE)
    reader.login(person["username"], person["_given"])
    _claim(reader, _make_share(admin, vault, _tag(admin), person["id"], max_downloads=1))
    return reader, vault["id"], path


@pytest.mark.parametrize("end,left", [("stays signed in", 0), ("signed out", 0), ("switched off", 1)])
def test_a_share_for_one_download_and_the_end_of_the_session(admin, reader, end, left):
    """A renewal cuts nothing. A download an administrator's act cut is given back; one the person cut by signing out
    is used up, like one they broke off. Mutations: every cut given back; none given back: caught."""
    _client, person, _path = reader
    sharing, vault, path = _a_share_for_one_download(admin, person)
    try:
        def then():
            if end == "signed out":
                assert sharing.post("/api/logout").status_code == 200
            elif end == "switched off":
                assert admin.patch(f"/users/{person['id']}", json={"is_active": False}).status_code == 200
        got, promised, _seconds = _read_slowly(sharing, path, {}, then, renewals=2 if end == "stays signed in" else 0)
        assert (got == promised) is (end == "stays signed in")
        time.sleep(2)             # the end of the response is recorded after its last byte
        if end == "switched off":
            assert admin.patch(f"/users/{person['id']}", json={"is_active": True}).status_code == 200
        again = ApiClient(BASE)
        again.login(person["username"], person["_given"])
        answers = []
        for _ in range(2):
            with again.session.get(BASE + path, stream=True, timeout=60) as r:
                answers.append(r.status_code)
        assert answers == ([200, 403] if left else [403, 403]), answers
    finally:
        admin.delete_vault(vault)
