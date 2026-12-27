"""While a large upload completes, the server goes on answering everyone else, on a running stack.

The web server answers every request from one event loop. Completing an upload reads its staged chunks,
encrypts them into the stored file and forces the file to the disk: seconds per GiB. That work ran on the
loop, so for its whole length the server answered nobody else, not even its health check. It now runs off
the loop (app/core/off_loop.py), each step to its end.

Here another client asks, one after the other and over and over while the work runs, the health check, a
vault listing, and a path the server does not have, which it answers on the loop alone, with no database:
- one resumable upload: every one of those requests is answered, the health check and the unknown path
  never wait as long as half of the work, and the unknown path never waits a second;
- two at once: both are stored whole and read back the same, and the others are answered meanwhile;
- a client that goes away the moment it asked for the completion: the upload is stored whole, listed once,
  and no file is left on the disk that no row lists;
- a copy of a large file to another vault (read, decrypted, encrypted again and synced): the others are
  answered meanwhile, and the copy reads back the same;
- a folder deleted while an upload into it completes: the delete is answered meanwhile, and the completion
  then says the folder was deleted, with nothing stored;
- a zero-knowledge upload refused at completion because the vault's key changed meanwhile: the refusal takes
  the vault's row lock, and the assembled file is then removed, which takes seconds. Every request that opens
  the vault (a listing records when it was opened) still answers at once, not after waiting for that lock.

The sizes are a few hundred MiB, so that the work takes long enough to show a pause. A single-request upload
is capped at 64 MiB by default, too short for that; tests/test_off_loop_callers.py reads its steps, and
every other step run off the loop, from the source.

Why those bounds. Work back on the loop stops it for most of its length, so a request asked then waits about
that long, more than half of it, or so few are asked during the work that it shows that way. A busy host with
room does neither. A listing does work of its own on the loop (it writes when the vault was opened), and that
write can wait a second or more on a disk busy with the upload, holding the loop as long; the requests above
are asked one after the other, so the unknown path is never asked while a listing is, and a listing's own
wait is reported, not bounded.
"""
import base64
import hashlib
import os
import subprocess
import threading
import time
import uuid

import pytest
import requests

from conftest import (
    ApiClient, create_zk_vault, ensure_ecc_keypair, post_zk, require_zk_first_chunk, zk_encrypt_name,
    zk_name_blind_index,
)

pytestmark = pytest.mark.integration

BASE = os.environ.get("VAULT_BASE_URL", "http://localhost:8200")
CHUNK = 5 * 1024 * 1024


def _container():
    return os.environ.get("VAULT_API_CONTAINER", "vault-api")


class _Asker:
    """Another client: asks the health check, a listing and an unknown path, one after the other, and records
    when each request was sent and how long its answer took."""

    def __init__(self, admin, vault_id):
        self.session = requests.Session()
        self.session.headers.update(admin.session.headers)
        self.unknown = f"{BASE}/no-such-path-{uuid.uuid4().hex}"
        self.urls = [f"{BASE}/health", f"{BASE}/vaults/{vault_id}/files", self.unknown]
        self.asked = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        i = 0
        while not self._stop.is_set():
            url = self.urls[i % len(self.urls)]
            i += 1
            sent = time.monotonic()
            try:
                status = self.session.get(url, timeout=60).status_code
            except requests.RequestException as exc:
                status = type(exc).__name__
            self.asked.append((sent, time.monotonic() - sent, url, status))
            time.sleep(0.05)

    def __enter__(self):
        self._thread.start()
        time.sleep(0.3)
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(70)

    def during(self, start, end):
        return [a for a in self.asked if start <= a[0] <= end]


def _payload(seed: bytes, size: int):
    """`size` bytes, the same on every call for one seed, and their SHA-256."""
    block = hashlib.sha256(seed).digest() * (CHUNK // 32)
    digest = hashlib.sha256()
    pieces = []
    left = size
    while left:
        piece = block[:min(CHUNK, left)]
        pieces.append(piece)
        digest.update(piece)
        left -= len(piece)
    return pieces, digest.hexdigest()


def _staged(admin, vault_id, name, pieces, size, folder_id=None):
    r = admin.post(f"/vaults/{vault_id}/uploads", json={
        "file_name": name, "total_size": size, "total_chunks": len(pieces), "chunk_size": CHUNK,
        **({"folder_id": folder_id} if folder_id else {})})
    assert r.status_code in (200, 201), r.text
    sid = r.json()["session_id"]
    for i, piece in enumerate(pieces):
        r = admin.session.put(f"{BASE}/vaults/{vault_id}/uploads/{sid}/chunks/{i}", data=piece, timeout=120)
        assert r.status_code == 200, r.text
    return sid


def _listed(admin, vault_id, name):
    items = admin.get(f"/vaults/{vault_id}/files").json()["items"]
    return [it for it in items if it.get("type") == "file" and it.get("name") == name]


def _read_back(admin, vault_id, file_id):
    digest = hashlib.sha256()
    with admin.session.get(f"{BASE}/vaults/{vault_id}/files/{file_id}/download", stream=True, timeout=600) as r:
        assert r.status_code == 200, r.text
        for piece in r.iter_content(1024 * 1024):
            digest.update(piece)
    return digest.hexdigest()


def _blobs_on_disk(vault_id):
    out = subprocess.run(["docker", "exec", _container(), "sh", "-c",
                          f"find /app/storage/{vault_id} -type f | wc -l"],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return int(out.stdout.strip())


def _being_written(vault_id) -> set:
    """The files that are not whole yet: one is ``<name>.part`` until then, in the storage's one folder for them, or
    beside its place where the vault's directory is on another file system (app/core/part_files.py)."""
    out = subprocess.run(["docker", "exec", _container(), "sh", "-c",
                          f"find /app/storage/.writing /app/storage/{vault_id} -name '*.part' -type f 2>/dev/null;:"],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return set(out.stdout.split())


@pytest.fixture
def vault(admin):
    v = admin.create_vault(name="completion-" + uuid.uuid4().hex[:8])
    try:
        yield v
    finally:
        admin.delete_vault(v["id"])


def _check_answered_during(asker, start, end):
    took = end - start
    during = asker.during(start, end)
    assert len(during) >= 3, f"too few requests were sent during {took:.2f} s of work: {during}"
    expected = {url: (404 if url == asker.unknown else 200) for url in asker.urls}
    assert all(status == expected[url] for _, _, url, status in during), during
    waits = {url.rsplit("/", 1)[-1]: max(t for _, t, u, _ in during if u == url) for url in asker.urls}
    listing = asker.urls[1].rsplit("/", 1)[-1]
    worst = max(t for name, t in waits.items() if name != listing)
    assert worst < took / 2, (
        f"a request sent during {took:.2f} s of work waited {worst:.2f} s, more than half of it: the work "
        f"stopped the loop (the longest wait of each: {waits})")
    alone = waits[asker.unknown.rsplit("/", 1)[-1]]
    assert alone < 1.0, (
        f"a request the server answers on the loop alone waited {alone:.2f} s during {took:.2f} s of work "
        f"(the longest wait of each: {waits})")


def test_others_are_answered_while_a_large_upload_completes(admin, vault):
    size = 192 * 1024 * 1024
    pieces, sha = _payload(b"one", size)
    sid = _staged(admin, vault["id"], "large.bin", pieces, size)
    with _Asker(admin, vault["id"]) as asker:
        start = time.monotonic()
        r = admin.session.post(f"{BASE}/vaults/{vault['id']}/uploads/{sid}/complete", timeout=600)
        end = time.monotonic()
        time.sleep(0.3)
    assert r.status_code == 200, r.text
    _check_answered_during(asker, start, end)
    (item,) = _listed(admin, vault["id"], "large.bin")
    assert _read_back(admin, vault["id"], item["id"]) == sha


def test_two_uploads_completing_at_once_are_both_stored_whole(admin, vault):
    size = 128 * 1024 * 1024
    files = {name: _payload(name.encode(), size) for name in ("first.bin", "second.bin")}
    sids = {name: _staged(admin, vault["id"], name, pieces, size) for name, (pieces, _sha) in files.items()}
    answers = {}

    def complete(name):
        client = requests.Session()
        client.headers.update(admin.session.headers)
        answers[name] = client.post(f"{BASE}/vaults/{vault['id']}/uploads/{sids[name]}/complete", timeout=600)

    with _Asker(admin, vault["id"]) as asker:
        start = time.monotonic()
        threads = [threading.Thread(target=complete, args=(name,)) for name in files]
        for t in threads:
            t.start()
        for t in threads:
            t.join(620)
        end = time.monotonic()
        time.sleep(0.3)
    assert {name: a.status_code for name, a in answers.items()} == {"first.bin": 200, "second.bin": 200}, \
        {name: a.text for name, a in answers.items()}
    _check_answered_during(asker, start, end)
    for name, (_pieces, sha) in files.items():
        (item,) = _listed(admin, vault["id"], name)
        assert _read_back(admin, vault["id"], item["id"]) == sha, name
    assert _blobs_on_disk(vault["id"]) == 2


def test_a_client_that_leaves_as_it_asks_for_the_completion_still_gets_its_file_stored_whole(admin, vault):
    size = 128 * 1024 * 1024
    pieces, sha = _payload(b"left", size)
    sid = _staged(admin, vault["id"], "left.bin", pieces, size)
    client = requests.Session()
    client.headers.update(admin.session.headers)
    with pytest.raises(requests.exceptions.ReadTimeout):
        # Sent, then given up on before any answer: the connection closes while the server completes it.
        client.post(f"{BASE}/vaults/{vault['id']}/uploads/{sid}/complete", timeout=(10, 0.2))
    client.close()
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline and not _listed(admin, vault["id"], "left.bin"):
        time.sleep(0.5)
    (item,) = _listed(admin, vault["id"], "left.bin")
    assert item["size"] == size, item
    assert _read_back(admin, vault["id"], item["id"]) == sha
    # The session is gone once its file is stored, and the vault's only file on the disk is that one.
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and any(
            s["session_id"] == sid for s in admin.get(f"/vaults/{vault['id']}/uploads").json()):
        time.sleep(0.5)
    assert all(s["session_id"] != sid for s in admin.get(f"/vaults/{vault['id']}/uploads").json())
    assert _blobs_on_disk(vault["id"]) == 1


def test_others_are_answered_while_a_file_is_copied_to_another_vault(admin, vault):
    size = 256 * 1024 * 1024
    pieces, sha = _payload(b"copied", size)
    sid = _staged(admin, vault["id"], "copied.bin", pieces, size)
    r = admin.session.post(f"{BASE}/vaults/{vault['id']}/uploads/{sid}/complete", timeout=600)
    assert r.status_code == 200, r.text
    source_id = r.json()["id"]
    other = admin.create_vault(name="copy-to-" + uuid.uuid4().hex[:8])
    try:
        with _Asker(admin, vault["id"]) as asker:
            start = time.monotonic()
            r = admin.session.post(f"{BASE}/vaults/{vault['id']}/files/{source_id}/copy",
                                   json={"dest_vault_id": other["id"]}, timeout=600)
            end = time.monotonic()
            time.sleep(0.3)
        assert r.status_code == 200, r.text
        _check_answered_during(asker, start, end)
        (item,) = _listed(admin, other["id"], "copied.bin")
        assert item["id"] == r.json()["id"]
        assert _read_back(admin, other["id"], item["id"]) == sha
    finally:
        admin.delete_vault(other["id"])


def test_a_folder_deleted_while_an_upload_into_it_completes_is_said_so(admin, vault):
    """Nothing holds the folder while the file is assembled, so a delete of it sent meanwhile is answered at
    once, and the file's row then cannot name it. The completion says the folder was deleted, not that a file
    of that name exists (there is none); nothing is stored, the session is gone and no file is left on the
    disk."""
    made = admin.post(f"/vaults/{vault['id']}/folders", json={"name": "going"})
    assert made.status_code in (200, 201), made.text
    folder_id = made.json()["folder"]["id"]
    size = 256 * 1024 * 1024
    pieces, _sha = _payload(b"gone", size)
    sid = _staged(admin, vault["id"], "into-gone.bin", pieces, size, folder_id=folder_id)
    answers = {}

    def complete():
        client = requests.Session()
        client.headers.update(admin.session.headers)
        try:
            answers["complete"] = client.post(f"{BASE}/vaults/{vault['id']}/uploads/{sid}/complete", timeout=600)
        except Exception as exc:  # noqa: BLE001 -- said in the assertions below, not lost with the thread
            answers["error"] = f"{type(exc).__name__}: {exc}"
        answers["ended"] = time.monotonic()

    assert _blobs_on_disk(vault["id"]) == 0
    others = _being_written(vault["id"])
    # A daemon, so a failure below does not leave the run waiting for its request to time out.
    thread = threading.Thread(target=complete, daemon=True)
    thread.start()
    # The folder is deleted once the completion is writing the file: it comes into the vault's directory only when it is
    # whole. Waiting on what is being written, not on a fixed pause, means a slow machine cannot send the delete before
    # the completion has begun.
    deadline = time.monotonic() + 120
    while not (written := _being_written(vault["id"]) - others):
        early = answers.get("error") or getattr(answers.get("complete"), "text", None)
        assert thread.is_alive(), f"the completion ended before its file was seen on the disk: {early}"
        assert time.monotonic() < deadline, "the completion wrote nothing within 120 s"
        time.sleep(0.05)
    deleted = admin.post(f"/vaults/{vault['id']}/folders/{folder_id}/delete")
    deleted_at = time.monotonic()
    thread.join(620)
    assert deleted.status_code == 200, deleted.text
    assert not thread.is_alive(), "the completion did not answer within 620 s"
    assert "error" not in answers, f"the completion's request failed: {answers.get('error')}"
    r = answers["complete"]
    assert deleted_at < answers["ended"], "the completion ended before the folder's delete did: nothing raced"
    assert r.status_code == 409, r.text
    assert r.json()["detail"] == ("The folder this file was going into was deleted or moved before the file was "
                                  "stored. Nothing has been stored."), r.text
    assert admin.get(f"/vaults/{vault['id']}/files").json()["items"] == []
    assert all(s["session_id"] != sid for s in admin.get(f"/vaults/{vault['id']}/uploads").json())
    assert _blobs_on_disk(vault["id"]) == 0 and not _being_written(vault["id"]) & written


@pytest.fixture
def zk_vault(admin):
    """A zero-knowledge vault, with the deployment's zero-knowledge setting put back as it was."""
    ensure_ecc_keypair(admin)
    before = admin.get("/settings").json().get("zero_knowledge_enabled") is True
    r = admin.put("/settings", json={"zero_knowledge_enabled": True})
    assert r.status_code == 200, r.text
    try:
        v = create_zk_vault(admin)
        try:
            yield v
        finally:
            admin.delete_vault(v["id"])
    finally:
        admin.put("/settings", json={"zero_knowledge_enabled": before})


def test_a_zero_knowledge_upload_refused_at_completion_keeps_the_vault_answering(admin, zk_vault):
    vid = zk_vault["id"]
    size = 52 * CHUNK                       # every chunk sent below is CHUNK bytes
    dek = os.urandom(32)
    name = "refused-%s.bin" % uuid.uuid4().hex[:8]
    object_id = str(uuid.uuid4())
    sealed = os.urandom(CHUNK)              # the browser's ciphertext: the server reads none of it
    require_zk_first_chunk(sealed)          # the session declares an attempt token
    r = admin.post(f"/vaults/{vid}/uploads", json={
        "total_size": size, "total_chunks": size // CHUNK, "chunk_size": CHUNK,
        "enc_name": zk_encrypt_name(name, dek, vid, "name", 1, obj_id=object_id),
        "name_bi": zk_name_blind_index(name, dek, vid, 1),
        "file_id": object_id, "blob_id": uuid.uuid4().hex, "zk_key_version": 1})
    assert r.status_code == 200, r.text
    sid = r.json()["session_id"]
    try:
        for i in range(size // CHUNK):
            r = admin.session.put(f"{BASE}/vaults/{vid}/uploads/{sid}/chunks/{i}", data=sealed, timeout=120,
                                  headers={"Content-Type": "application/octet-stream"})
            assert r.status_code == 200, r.text
        # The vault's key changes while the upload waits to be completed: it was encrypted under the old one.
        post_zk(admin, f"/ecc/vaults/{vid}/rekey", json={
            "from_version": 1, "to_version": 2, "revoke_user_id": None,
            "member_keys": [{"user_id": str(admin.user["id"]),
                             "wrapped_dek": base64.b64encode(os.urandom(48)).decode(),
                             "ephemeral_public_key": base64.b64encode(os.urandom(48)).decode()}],
        }).raise_for_status()

        with _Asker(admin, vid) as asker:
            start = time.monotonic()
            r = admin.session.post(f"{BASE}/vaults/{vid}/uploads/{sid}/complete", json={"file_id": object_id},
                                   timeout=600)
            end = time.monotonic()
            time.sleep(0.3)
        assert r.status_code == 409, r.text
        assert r.json()["detail"]["code"] == "stale_zk_epoch", r.text
        _check_answered_during(asker, start, end)
        # Nothing was stored: the assembled file is gone from the disk.
        assert not [it for it in admin.get(f"/vaults/{vid}/files").json()["items"] if it.get("type") == "file"]
        assert _blobs_on_disk(vid) == 0
    finally:
        admin.delete(f"/vaults/{vid}/uploads/{sid}")
