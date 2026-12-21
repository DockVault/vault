"""Live lane: six people upload into one vault with a password at once, and no upload fails.

Every request into such a vault has the password checked: opening an upload, each chunk, its completion, a listing. On
a small server the checks go one at a time, so thirty uploads at once (the page sends five files of each person at
once) meet the limit of checks that may wait: each was then answered busy at once, the page did not send it again, and
the file failed. Now a request waits a few seconds for a place, and the page waits as long as a busy answer asks and
sends it again, four times at most. This does what the page does and expects every file there, whole.

Run against a container with 336 MiB and one check at a time, it is also the load of the memory measurement in
docs/resource-budgets.md. The counts go to the log.
"""
import hashlib
import threading
import time
from collections import Counter

import pytest

from conftest import ApiClient, personal, unique

pytestmark = pytest.mark.integration

PEOPLE, FILES, CHUNKS, CHUNK = 6, 5, 4, 256 * 1024
# A personal vault is its owner's alone, so there the six are one account on six devices, and an account may have 25
# uploads open at once (POST /uploads answers 429 past that): four files a device, 24 at once.
OWN_DEVICE_FILES = 4
PASSWORD = "Vault-Pass-2026!"
RETRIES, WAIT_MOST = 4, 15                          # static/js/app.js, _fetchWhenFree


def _as_the_page(seen, verb, *args, **kwargs):
    """One request, sent again while the server answers busy, as the page does."""
    for attempt in range(RETRIES + 1):
        answer = verb(*args, **kwargs)
        seen[answer.status_code] += 1
        wait = int(answer.headers.get("Retry-After") or 0)
        if answer.status_code != 503 or not wait or wait > WAIT_MOST or attempt == RETRIES:
            return answer
        time.sleep(wait)


@pytest.fixture
def six(admin, request):
    """Six signed-in clients of people who may write into one vault with a password, and the vault."""
    vault = admin.create_vault(password=PASSWORD)
    request.addfinalizer(lambda: admin.delete_vault(vault["id"], vault_password=PASSWORD))
    clients = []
    for _ in range(PEOPLE):
        client = ApiClient()
        if personal():                              # a personal vault is its owner's alone: the owner on six devices
            client.token, client.user = admin.token, admin.user
            client.session.headers["Authorization"] = admin.session.headers["Authorization"]
        else:
            person = admin.create_user(role="user")
            request.addfinalizer(lambda p=person: admin.delete_user(p["id"]))
            shared = admin.post(f"/vaults/{vault['id']}/permissions", json={"user_id": person["id"], "level": "write"},
                                headers={"X-Vault-Password": PASSWORD})
            assert shared.status_code in (200, 201), shared.text
            client.login(person["_username"], person["_password"])
        clients.append(client)
    return vault, clients


def test_six_people_upload_into_one_vault_with_a_password_at_once(admin, six):
    vault, clients = six
    root, opened = f"/vaults/{vault['id']}", {"X-Vault-Password": PASSWORD}
    files = OWN_DEVICE_FILES if personal() else FILES
    seen, failed, sent, begin = Counter(), [], {}, threading.Barrier(PEOPLE * files)

    def upload(client, name):
        body = hashlib.sha256(name.encode()).digest() * (CHUNK * CHUNKS // 32)
        sent[name] = len(body)
        try:
            begin.wait(60)
            answer = _as_the_page(seen, client.post, f"{root}/uploads", headers=opened, json={
                "file_name": name, "total_size": len(body), "total_chunks": CHUNKS, "chunk_size": CHUNK,
                "mime_type": "application/octet-stream"})
            assert answer.status_code == 200, ("open", answer.status_code, answer.text)
            session = f"{root}/uploads/{answer.json()['session_id']}"
            for n in range(CHUNKS):
                answer = _as_the_page(seen, client.put, f"{session}/chunks/{n}", data=body[n * CHUNK:(n + 1) * CHUNK],
                                      headers={**opened, "Content-Type": "application/octet-stream"})
                assert answer.status_code == 200, ("chunk", n, answer.status_code, answer.text)
            answer = _as_the_page(seen, client.get, f"{root}/files", headers=opened)
            assert answer.status_code == 200, ("listing", answer.status_code, answer.text)
            answer = _as_the_page(seen, client.post, f"{session}/complete", json={}, headers=opened)
            assert answer.status_code == 200, ("complete", answer.status_code, answer.text)
        except Exception as why:  # noqa: BLE001 -- every upload that failed is named below
            failed.append((name, repr(why)[:300]))

    threads = [threading.Thread(target=upload, args=(client, f"{unique('six')}-{n}.bin"))
               for client in clients for n in range(files)]
    started = time.monotonic()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    print("six people, %d files: %.1f s, answers %s" % (len(threads), time.monotonic() - started, dict(seen)))
    assert failed == []
    there = {i["name"]: i["size"] for i in admin.get(f"{root}/files", headers=opened).json()["items"]
             if not i.get("in_progress")}
    assert there == sent
