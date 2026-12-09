"""The vault's size counter, under concurrent uploads.

A vault's size limit is enforced against `Vault.total_size_bytes`. That counter was maintained with
`vault.total_size_bytes += n` in Python -- a read-modify-write with no lock on the row -- so two
completions that overlap each load the same starting value, each add their own size, and the second
commit overwrites the first. The arithmetic is lost, and with it the limit: a vault fills past its
ceiling with every upload returning success, because each one checked against a total that was
already wrong.

Found by measurement, not by review: a run that moved 2.5 GB into a 1 GB vault succeeded while a
smaller sequential run of 1.5 GB was correctly refused. Sequentially the limit holds. That
asymmetry is the whole bug.

The check itself is a read and a decision, and the commit comes later. Uploads, copies and moves
finish in threads of their own, so two of them can read the same total; the check that holds is the
one made again as each file's row is written, under the vault's row lock and, for the deployment's
storage limit, a lock of its own (tests/test_storage_room_at_finish.py reads it offline). The tests
here finish several at the same moment and count what was stored.
"""

from __future__ import annotations

import http.client
import os
import subprocess
import threading
import uuid
from urllib.parse import urlparse

import pytest

from conftest import ApiClient, unique, upload_room_missing

pytestmark = pytest.mark.integration

MB = 1024 * 1024
_OCTET = {"Content-Type": "application/octet-stream"}


def _chunked_multipart_upload(client, vault_id, name, body):
    """POST a multipart file with NO Content-Length, forcing Transfer-Encoding: chunked.

    This is the path the atomic completion-time reservation cannot cover: the reservation is only
    taken when a Content-Length declares the size up front, so a streaming client that omits it
    (which any chunked client does by default) reaches the completion check defended only by the
    freshly-read total. `requests` cannot emit a chunked body for a multipart form -- a generator
    body raises -- so it is hand-rolled on http.client, whose generator body produces exactly the
    chunked transfer the reservation path skips. Returns the HTTP status (or "error").
    """
    boundary = "----dvchunk" + uuid.uuid4().hex
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="files"; filename="{name}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode()
    payload = head + body + f"\r\n--{boundary}--\r\n".encode()
    # This @pytest.mark.integration suite runs against the local/staged http instance
    # (VAULT_BASE_URL default http://localhost:8200); it never targets an https endpoint.
    parsed = urlparse(client.base_url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=600)
    try:
        conn.request(
            "POST", f"/vaults/{vault_id}/files",
            body=iter([payload]),          # a generator body => no Content-Length => chunked
            headers={
                "Authorization": f"Bearer {client.token}",
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
        )
        resp = conn.getresponse()
        resp.read()
        return resp.status
    except Exception:                      # noqa: BLE001
        return "error"
    finally:
        conn.close()


def _upload_one(client, vault_id, name, body):
    """One resumable upload, start to finish. Returns the HTTP status of the completion."""
    init = client.post(f"/vaults/{vault_id}/uploads", json={
        "file_name": name, "total_size": len(body), "total_chunks": 1,
        "chunk_size": len(body), "mime_type": "application/octet-stream",
    })
    if init.status_code != 200:
        return init.status_code
    session = init.json()["session_id"]
    put = client.put(f"/vaults/{vault_id}/uploads/{session}/chunks/0", data=body, headers=_OCTET)
    if put.status_code != 200:
        return put.status_code
    return client.post(f"/vaults/{vault_id}/uploads/{session}/complete").status_code


def test_concurrent_uploads_are_all_counted_against_the_vault(admin):
    """Every stored byte must reach the counter the limit is checked against.

    Not a test about limits: a test about arithmetic. Six uploads that all succeed must leave the
    vault reporting six uploads' worth, whatever order they finished in.
    """
    made = admin.post("/vaults", json={
        "name": unique("accounting"), "vault_type": "standard", "size_limit_gb": 1,
    })
    assert made.status_code == 200, made.text
    vault_id = made.json()["id"]
    try:
        each = 8 * MB
        count = 6
        body = b"A" * each
        statuses = []
        lock = threading.Lock()

        def _run(index):
            status = _upload_one(admin, vault_id, unique(f"acc{index}") + ".bin", body)
            with lock:
                statuses.append(status)

        threads = [threading.Thread(target=_run, args=(i,)) for i in range(count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=300)

        # Not every attempt has to be admitted: an account has a ceiling on concurrent upload
        # sessions and some of these legitimately meet it. What must hold is that the vault counts
        # exactly what it stored -- the assertion is about arithmetic, not about admission.
        stored = sum(1 for status in statuses if status == 200)
        assert stored >= 2, (
            f"too few uploads were admitted to say anything about concurrency: {sorted(statuses)}")

        listing = admin.get(f"/vaults/{vault_id}/files")
        assert listing.status_code == 200
        files = [item for item in listing.json()["items"] if item["type"] == "file"]
        assert len(files) == stored, (
            f"{stored} uploads reported success but {len(files)} files exist")

        reported = admin.get(f"/vaults/{vault_id}").json().get("total_size_bytes") or 0
        assert reported == stored * each, (
            f"{stored} uploads of {each // MB} MB each are stored, but the vault reports "
            f"{reported / MB:.0f} MB rather than {stored * each / MB:.0f} MB. The counter the size "
            "limit is checked against has lost increments, so the limit no longer bounds anything")
    finally:
        # POST, not DELETE: there is no DELETE route and the 405 was never asserted,
        # so every run of this file used to leave its vaults behind.
        admin.post(f"/vaults/{vault_id}/delete")


def test_a_vault_cannot_be_filled_past_its_limit_by_uploading_in_parallel(admin):
    """The consequence, stated as the property an operator relies on.

    A size limit that holds when uploads arrive one at a time and not when they overlap is not a
    limit. Some of these uploads must be refused; what must never happen is all of them being
    accepted.

    Correct counting alone does not hold it. With completions running in threads of their own and
    nothing serialising the check, one account's six parallel uploads were all accepted into a
    64 MB vault. What serialises it is the vault's row lock, taken for the check as each file's row
    is written and held until that row commits.
    """
    made = admin.post("/vaults", json={
        "name": unique("ceiling"), "vault_type": "standard", "size_limit_gb": 64 / 1024,
    })
    assert made.status_code == 200, made.text
    vault_id = made.json()["id"]
    try:
        limit = admin.get(f"/vaults/{vault_id}").json().get("size_limit") or 0
        assert limit > 0, "this vault has no ceiling, so nothing here is being tested"

        each = 24 * MB
        count = 6                                    # 144 MB into a 64 MB vault
        body = b"B" * each
        statuses = []
        lock = threading.Lock()

        def _run(index):
            status = _upload_one(admin, vault_id, unique(f"ceil{index}") + ".bin", body)
            with lock:
                statuses.append(status)

        threads = [threading.Thread(target=_run, args=(i,)) for i in range(count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=300)

        accepted = sum(1 for status in statuses if status == 200)
        assert accepted < count, (
            f"all {count} uploads were accepted into a vault that holds {limit / MB:.0f} MB; "
            "the ceiling does not survive concurrency")

        listing = admin.get(f"/vaults/{vault_id}/files")
        files = [item for item in listing.json()["items"] if item["type"] == "file"]
        assert len(files) * each <= limit, (
            f"{len(files)} files of {each // MB} MB are stored in a {limit / MB:.0f} MB vault; "
            "the limit was exceeded rather than enforced")
    finally:
        # POST, not DELETE: there is no DELETE route and the 405 was never asserted,
        # so every run of this file used to leave its vaults behind.
        admin.post(f"/vaults/{vault_id}/delete")


def test_the_limit_holds_when_separate_accounts_upload_into_one_vault(admin):
    """Separate accounts, which do not share an account's ceiling on simultaneous upload sessions.

    Five accounts, released together from a barrier so their completions land at the same moment,
    must not put 120 MB into a 64 MB vault. Each completion reads the vault's total under the
    vault's row lock as its row is written, and holds the lock until that row commits, so the next
    completion reads a total that counts it: the reads serialise. Read without that lock, all five
    were accepted. If this test ever fails, start from that lock (VaultService._claim_room).
    """
    from conftest import ApiClient

    made = admin.post("/vaults", json={
        "name": unique("shared-ceiling"), "vault_type": "standard", "size_limit_gb": 64 / 1024,
    })
    assert made.status_code == 200, made.text
    vault_id = made.json()["id"]
    limit = admin.get(f"/vaults/{vault_id}").json().get("size_limit") or 0
    assert limit > 0

    accounts = []
    try:
        for _ in range(5):
            user = admin.create_user()
            granted = admin.post(f"/vaults/{vault_id}/permissions",
                                 json={"user_id": user["id"], "level": "write"})
            assert granted.status_code in (200, 201), granted.text
            client = ApiClient()
            client.login(user["_username"], user["_password"])
            accounts.append((user, client))

        each = 24 * MB
        body = b"M" * each
        statuses = []
        lock = threading.Lock()
        # Released together, so the completions -- the part that checks the limit -- overlap
        # instead of being spread out by how long the bytes take to arrive.
        gate = threading.Barrier(len(accounts))

        def _run(index, client):
            outcome = None
            try:
                init = client.post(f"/vaults/{vault_id}/uploads", json={
                    "file_name": f"shared-{index}.bin", "total_size": len(body),
                    "total_chunks": 1, "chunk_size": len(body),
                    "mime_type": "application/octet-stream"})
                if init.status_code != 200:
                    outcome = init.status_code
                else:
                    session = init.json()["session_id"]
                    put = client.put(f"/vaults/{vault_id}/uploads/{session}/chunks/0",
                                     data=body, headers=_OCTET)
                    outcome = put.status_code if put.status_code != 200 else None
                    if outcome is None:
                        gate.wait(timeout=300)
                        outcome = client.post(
                            f"/vaults/{vault_id}/uploads/{session}/complete").status_code
            except Exception:                        # noqa: BLE001
                outcome = "error"
            finally:
                if outcome is not None and not gate.broken:
                    try:
                        gate.wait(timeout=1)         # never strand the others behind a failure
                    except Exception:                # noqa: BLE001
                        gate.abort()
            with lock:
                statuses.append(outcome)

        threads = [threading.Thread(target=_run, args=(i, c))
                   for i, (_user, c) in enumerate(accounts)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=600)

        reported = admin.get(f"/vaults/{vault_id}").json().get("total_size_bytes") or 0
        assert reported <= limit, (
            f"five accounts put {reported / MB:.0f} MB into a {limit / MB:.0f} MB vault "
            f"({sorted(map(str, statuses))}); the limit does not survive concurrent accounts: the "
            "check as each row is written must read the vault's total under its row lock")
    finally:
        # POST, not DELETE: there is no DELETE route and the 405 was never asserted,
        # so every run of this file used to leave its vaults behind.
        admin.post(f"/vaults/{vault_id}/delete")
        for user, _client in accounts:
            admin.delete_user(user["id"])


def test_the_direct_multipart_path_cannot_exceed_the_ceiling_either(admin, admin_creds):
    """The chunked multipart path, driven the way the reservation was actually bypassed.

    The resumable path took an atomic reservation and held; this direct multipart path only takes
    one when Content-Length declares the size up front. A streaming client that omits that header --
    which any chunked client does by default -- had no reservation and was defended only by a total
    read once before the bytes landed and stale by the time they did. `requests` cannot emit a
    chunked multipart body (a generator body raises), which is exactly why the earlier version of
    this test could not reproduce the hole and sat skipped: it was sending Content-Length requests
    against a path whose weakness is the absence of that header. This drives the real chunked path
    on http.client and pins the in-stream re-gate that now closes it.

    (1) A single chunked request whose body alone exceeds the ceiling must be refused (413) and
        store nothing -- with no reservation, only the in-stream re-gate stands between it and a
        breach.
    (2) Eight concurrent 16 MB chunked uploads into a 64 MB vault (128 MB offered), each on its own
        client and connection so they genuinely overlap: some succeed (non-vacuous) but the stored
        total never crosses the ceiling.
    """
    made = admin.post("/vaults", json={
        "name": unique("multipart-ceiling"), "vault_type": "standard",
        "size_limit_gb": 64 / 1024,
    })
    assert made.status_code == 200, made.text
    vault_id = made.json()["id"]
    try:
        limit = admin.get(f"/vaults/{vault_id}").json().get("size_limit") or 0
        assert limit > 0

        # (1) single over-ceiling chunked upload -> refused, stores nothing
        over = _chunked_multipart_upload(admin, vault_id, "over.bin", b"D" * (limit + MB))
        assert over == 413, f"a single over-ceiling chunked upload was not refused (got {over})"
        assert (admin.get(f"/vaults/{vault_id}").json().get("total_size_bytes") or 0) == 0, \
            "the refused over-ceiling upload still stored bytes"

        # (2) concurrent chunked uploads must not breach the ceiling
        each = 16 * MB
        count = 8                                     # 128 MB into a 64 MB vault
        body = b"D" * each
        statuses = []
        lock = threading.Lock()

        # Each thread gets its OWN client. Sharing one meant sharing one pooled connection, which
        # serialised the requests and made this test unable to fail -- confirmed on the resumable
        # variant by restoring the defect and watching it pass anyway.
        clients = []
        for _ in range(count):
            one = ApiClient()
            one.login(admin_creds["username"], admin_creds["password"])
            clients.append(one)

        def _run(index):
            status = _chunked_multipart_upload(clients[index], vault_id, f"mp-{index}.bin", body)
            with lock:
                statuses.append(status)

        # daemon threads: if one ever wedged on a socket, join() times out but the thread can't
        # keep pytest alive at exit (and can't outlive teardown deleting the vault under it).
        threads = [threading.Thread(target=_run, args=(i,), daemon=True) for i in range(count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=600)
        assert all(not t.is_alive() for t in threads), "a chunked upload thread did not finish in time"

        reported = admin.get(f"/vaults/{vault_id}").json().get("total_size_bytes") or 0
        # Non-vacuity first. `reported <= limit` is trivially true when every upload failed, and
        # an earlier version of this test passed in half a second doing exactly that -- proving
        # nothing while looking like a guard.
        assert any(status == 200 for status in statuses), (
            f"no upload succeeded, so the ceiling was never tested: {sorted(map(str, statuses))}")
        assert reported > 0, "nothing was stored, so this test proved nothing"
        assert reported <= limit, (
            f"{reported / MB:.0f} MB was stored in a {limit / MB:.0f} MB vault "
            f"({sorted(map(str, statuses))}); the chunked multipart path does not enforce the "
            "ceiling under concurrency")
    finally:
        admin.post(f"/vaults/{vault_id}/delete")


def _store(client, vault_id, name, body):
    """One resumable upload, start to finish, that must succeed. Returns the new file's id."""
    init = client.post(f"/vaults/{vault_id}/uploads", json={
        "file_name": name, "total_size": len(body), "total_chunks": 1,
        "chunk_size": len(body), "mime_type": "application/octet-stream",
    })
    assert init.status_code == 200, init.text
    session = init.json()["session_id"]
    put = client.put(f"/vaults/{vault_id}/uploads/{session}/chunks/0", data=body, headers=_OCTET)
    assert put.status_code == 200, put.text
    done = client.post(f"/vaults/{vault_id}/uploads/{session}/complete")
    assert done.status_code == 200, done.text
    return done.json()["id"]


def _files_on_disk(vault_id):
    """How many files the vault's storage directory holds, asked of the running container."""
    container = os.environ.get("VAULT_API_CONTAINER", "vault-api")
    out = subprocess.run(["docker", "exec", container, "sh", "-c",
                          f"find /app/storage/{vault_id} -type f 2>/dev/null | wc -l"],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return int(out.stdout.strip())


def _clients(admin_creds, count):
    """`count` clients of their own, so that requests sent together really overlap (one shared client
    shares one pooled connection, which serialises them)."""
    out = []
    for _ in range(count):
        one = ApiClient()
        one.login(admin_creds["username"], admin_creds["password"])
        out.append(one)
    return out


def _all_at_once(calls):
    """Run each call in its own thread, released together. Returns their answers, in order."""
    answers = [None] * len(calls)
    gate = threading.Barrier(len(calls))

    def _run(index):
        try:
            gate.wait(timeout=120)
            answers[index] = calls[index]()
        except Exception as exc:                     # noqa: BLE001
            answers[index] = exc

    threads = [threading.Thread(target=_run, args=(i,), daemon=True) for i in range(len(calls))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=600)
    assert all(not t.is_alive() for t in threads), "a request sent together with the others did not finish"
    return answers


@pytest.mark.parametrize("action", ["copy", "move"])
def test_copies_and_moves_finishing_at_once_cannot_fill_a_vault_past_its_limit(admin, admin_creds, action):
    """A copy, or a move to another vault, re-encrypts the whole file into the destination. Its limit is
    checked before that, and again as the new row is written. Twelve started together all pass the first
    check (the destination is empty) and finish together, so the second check is the one that holds: 17 MB
    take four 4 MB files, and the other eight are refused. A refused copy leaves no file on the disk, and a
    refused move leaves its source where it was. (Many small ones: the more finish at the same moment, the
    surer two of them meet at the check.)"""
    each, count, fit = 4 * MB, 12, 4
    room = fit * each + MB
    source = admin.post("/vaults", json={"name": unique(f"{action}-from"), "vault_type": "standard",
                                         "size_limit_gb": 1})
    assert source.status_code == 200, source.text
    source_id = source.json()["id"]
    made = admin.post("/vaults", json={"name": unique(f"{action}-into"), "vault_type": "standard",
                                       "size_limit_gb": room / 1024 ** 3})
    assert made.status_code == 200, made.text
    dest_id = made.json()["id"]
    try:
        limit = admin.get(f"/vaults/{dest_id}").json().get("size_limit") or 0
        assert fit * each <= limit < (fit + 1) * each, limit
        file_ids = [_store(admin, source_id, f"{action}-{i}.bin", os.urandom(each)) for i in range(count)]
        clients = _clients(admin_creds, count)

        def _one(client, file_id):
            return lambda: client.post(f"/vaults/{source_id}/files/{file_id}/{action}",
                                       json={"dest_vault_id": dest_id}).status_code

        answers = _all_at_once([_one(c, f) for c, f in zip(clients, file_ids)])
        assert sorted(map(str, answers)) == ["200"] * fit + ["413"] * (count - fit), (
            f"{action}: {sorted(map(str, answers))}; {limit // MB} MB hold exactly {fit} of {count} "
            f"{each // MB} MB files")

        stored = admin.get(f"/vaults/{dest_id}").json().get("total_size_bytes") or 0
        listed = [it for it in admin.get(f"/vaults/{dest_id}/files").json()["items"] if it["type"] == "file"]
        assert (stored, len(listed)) == (fit * each, fit), (stored, len(listed))
        # The refused ones were removed: the destination holds the files it lists, nothing else.
        assert _files_on_disk(dest_id) == fit
        left = [it for it in admin.get(f"/vaults/{source_id}/files").json()["items"] if it["type"] == "file"]
        assert len(left) == (count if action == "copy" else count - fit), [it["name"] for it in left]
    finally:
        admin.post(f"/vaults/{dest_id}/delete")
        admin.post(f"/vaults/{source_id}/delete")


def test_the_deployment_storage_limit_holds_when_uploads_into_different_vaults_finish_at_once(admin, admin_creds):
    """The deployment's storage limit sums every vault, so no single vault's lock serialises it. Twelve
    uploads into twelve vaults with no limit of their own, completed together, with 17 MB of the deployment
    left: four 4 MB files fit, and the other eight are refused with the deployment's answer. (Many small ones:
    the more finish at the same moment, the surer two of them meet at the check.)"""
    each, count, fit = 4 * MB, 12, 4
    room = fit * each + MB
    gib = 1024 ** 3
    vaults = []
    # The twelve sessions are open together, so the administrator needs room for twelve under its bound on open
    # sessions: said before anything is made, rather than as a 429 part-way through the opening.
    missing = upload_room_missing(admin, count)
    if missing is not None:
        pytest.fail(missing)
    before = admin.get("/settings").json().get("deployment_storage_limit_gb")
    try:
        for i in range(count):
            made = admin.post("/vaults", json={"name": unique(f"deployment-{i}"), "vault_type": "standard"})
            assert made.status_code == 200, made.text
            vaults.append(made.json()["id"])
        sessions = []
        for vault_id in vaults:
            init = admin.post(f"/vaults/{vault_id}/uploads", json={
                "file_name": "share.bin", "total_size": each, "total_chunks": 1, "chunk_size": each,
                "mime_type": "application/octet-stream"})
            assert init.status_code == 200, init.text
            session = init.json()["session_id"]
            put = admin.put(f"/vaults/{vault_id}/uploads/{session}/chunks/0", data=os.urandom(each),
                            headers=_OCTET)
            assert put.status_code == 200, put.text
            sessions.append(session)

        # The live limit, as an administrator sets it: what it counts now (the vaults' stored bytes and those
        # legal holds keep), and room for four more.
        stats = admin.get("/storage/stats").json()
        used, counted = stats["used"], stats["on_disk_bytes"]
        pinned = admin.put("/settings", json={"deployment_storage_limit_gb": (counted + room) / gib})
        assert pinned.status_code in (200, 204), pinned.text
        limit = admin.get("/storage/stats").json()["limit_bytes"]
        assert fit * each <= limit - counted < (fit + 1) * each, (counted, limit)

        clients = _clients(admin_creds, count)

        def _one(client, vault_id, session):
            def call():
                r = client.post(f"/vaults/{vault_id}/uploads/{session}/complete")
                return r.status_code, r.text
            return call

        answers = _all_at_once([_one(c, v, s) for c, v, s in zip(clients, vaults, sessions)])
        codes = sorted(str(a[0]) if isinstance(a, tuple) else repr(a) for a in answers)
        assert codes == ["200"] * fit + ["413"] * (count - fit), (
            f"{codes}; {room // MB} MB of the deployment hold exactly {fit} of {count} {each // MB} MB files")
        assert all("storage limit" in a[1] for a in answers if isinstance(a, tuple) and a[0] == 413), answers

        added = sum(admin.get(f"/vaults/{v}").json().get("total_size_bytes") or 0 for v in vaults)
        assert added == fit * each, f"{added / MB:.0f} MB were stored with {room // MB} MB of the deployment left"
        assert sum(_files_on_disk(v) for v in vaults) == fit
        assert admin.get("/storage/stats").json()["used"] == used + fit * each
    finally:
        # The vaults first: a limit cannot be put back below what is stored.
        for vault_id in vaults:
            admin.post(f"/vaults/{vault_id}/delete")
        restored = admin.put("/settings", json={"deployment_storage_limit_gb": before})
    assert restored.status_code in (200, 204), restored.text
