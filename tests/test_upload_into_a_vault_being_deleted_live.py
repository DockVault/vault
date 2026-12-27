"""Live: a vault deleted while the last step of an upload into it runs: the sender reads that, not an internal error.

Nothing holds the vault while the file is put together (seconds per GiB), and its deletion takes its directory along.
The file is written elsewhere until it is whole (app/core/part_files.py), so it then has no place to go to, and the step
removes what it wrote. The step failed on whatever it met next, a missing directory, file or row, and the sender was
told of an internal error, or on an upload link's page nothing they could use. A folder deleted in between was already
said so (tests/test_upload_completion_answers_others_live.py).
"""
import os
import subprocess
import threading
import time

import pytest
import requests

from test_api_upload_links_collect import (  # noqa: F401
    _MB, _mk_receiver, _mk_tag, _psql, receivers_enabled)

pytestmark = pytest.mark.integration

BASE = os.environ.get("VAULT_BASE_URL", "http://localhost:8200")
API = os.environ.get("VAULT_API_CONTAINER", "vault-api")
SAID = "The vault this file was going into was deleted before the file was stored. Nothing has been stored."
SIZE, PIECE = 240 * _MB, 8 * _MB


def _found(where) -> set:
    """What ``find`` finds in the API container; a directory that is not there holds nothing."""
    out = subprocess.run(["docker", "exec", API, "sh", "-c", f"find {where} 2>/dev/null; true"],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return set(out.stdout.split())


def _being_written(vault_id) -> set:
    """The files that are not whole yet: one is ``<name>.part`` until then, in the storage's one folder for them, or
    beside its place where the vault's directory is on another file system (app/core/part_files.py)."""
    return _found(f"/app/storage/.writing /app/storage/{vault_id} -type f -name '*.part'")


def _on_disk(vault_id, session, written) -> set:
    """The files of the vault and of the upload session's pieces on the vault's disk, and of ``written`` those that
    are still there."""
    return _found(f"/app/storage/{vault_id} /app/storage/_uploads/{session} {' '.join(written)} -type f")


def _signed_in(admin):
    vault = admin.create_vault()["id"]
    at = f"/vaults/{vault}/uploads"
    opened = admin.post(at, json={"file_name": "a.bin", "total_size": SIZE, "total_chunks": SIZE // PIECE,
                                  "chunk_size": PIECE})
    return vault, at, opened.json()["session_id"], dict(admin.session.headers)


def _through_a_link(admin):
    tag = _mk_tag(admin, max_file_bytes_cap=600 * _MB, max_total_bytes_cap=1200 * _MB)
    link = _mk_receiver(admin, tag_id=tag["id"], max_total_bytes=800 * _MB)
    at = f"/receivers/{link['token']}/upload-session"
    opened = requests.post(BASE + at, json={"filename": "a.bin", "total_size": SIZE, "total_chunks": SIZE // PIECE},
                           timeout=60)
    assert opened.status_code == 200, opened.text
    return link["vault_id"], at, opened.json()["session_id"], {}


@pytest.mark.parametrize("way", [_signed_in, _through_a_link], ids=["signed in", "an upload link"])
def test_the_vault_deleted_while_an_upload_into_it_completes_is_said_so(admin, receivers_enabled, way):  # noqa: F811
    """Mutations: the steps not asked whether the vault went: 500, caught; what was written of the file left on the
    disk: caught."""
    vault, at, session, headers = way(admin)
    piece = os.urandom(PIECE)
    for i in range(SIZE // PIECE):
        sent = requests.put(f"{BASE}{at}/{session}/chunks/{i}", data=piece, timeout=120,
                            headers={**headers, "Content-Type": "application/octet-stream"})
        assert sent.status_code == 200, sent.text
    answers = {}

    def complete():
        try:
            answers["got"] = requests.post(f"{BASE}{at}/{session}/complete", headers=headers, json={}, timeout=600)
        except requests.RequestException as failed:
            answers["error"] = type(failed).__name__
    others = _being_written(vault)
    finish = threading.Thread(target=complete, daemon=True)
    finish.start()
    # Deleted once the file is being written.
    ends = time.monotonic() + 120
    while not (written := _being_written(vault) - others):
        assert finish.is_alive() and time.monotonic() < ends, answers
    deleted = admin.delete_vault(vault)
    raced = finish.is_alive()
    finish.join(620)
    assert raced, "the upload was done before the vault was deleted: nothing raced"
    assert "got" in answers, answers
    assert (answers["got"].status_code, answers["got"].json()["detail"]) == (409, SAID), answers["got"].text
    assert deleted is None or deleted.status_code == 200, deleted.text
    assert _psql(f"SELECT count(*) FROM chunked_upload_sessions WHERE id = '{session}'") == "0"
    ends = time.monotonic() + 30                    # no answer waits for the removal of an upload's pieces
    while (left := _on_disk(vault, session, written)) and time.monotonic() < ends:
        time.sleep(0.2)
    assert not left
