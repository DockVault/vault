"""A download so long that the database ended its connection is still recorded as finished, on a running stack.

A download keeps its request's connection, in a transaction, while it is sent. The database ends one that has waited in
a transaction for ten minutes (idle_in_transaction_session_timeout in the setup files). The whole file arrived all the
same, but the record that it did was written on that connection, and lost: the audit log said that the download was
authorized, and nothing of its end. Here the test ends the connection itself instead of waiting ten minutes.
"""
import os
import time

import pytest

from _account_change_helpers import psql
from conftest import unique
from test_copies_on_the_transfer_ceiling_live import BASE, HELD_SIZE, MB, _payload, _session, _SmallWindow, _upload

pytestmark = pytest.mark.integration


@pytest.mark.parametrize("part", [False, True], ids=["the whole file", "a range of it"])
def test_a_download_whose_connection_the_database_ended_is_recorded(admin, part):
    vault = admin.create_vault(name=unique("long-download"))
    try:
        file_id = _upload(admin, vault["id"], "long.bin", _payload(os.urandom(16), HELD_SIZE)[0])
        s = _session(admin)
        s.mount("http://", _SmallWindow())
        s.mount("https://", _SmallWindow())
        asked = {"Range": f"bytes=0-{HELD_SIZE - 2}"} if part else {}
        with s.get(f"{BASE}/vaults/{vault['id']}/files/{file_id}/download", stream=True, timeout=600,
                   headers=asked) as held:
            assert held.status_code == (206 if part else 200)
            pieces = held.iter_content(MB)
            got = len(next(pieces))
            time.sleep(1)
            ended = psql("SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity "
                         "WHERE state = 'idle in transaction' AND query LIKE '%users%'")
            assert int(ended) >= 1, "the download holds no connection in a transaction: this test ends none"
            got += sum(len(piece) for piece in pieces)
        assert got == HELD_SIZE - (1 if part else 0)
        action = "file_download_range" if part else "file_download_completed"
        for _ in range(20):
            said = psql(f"SELECT status FROM audit_logs WHERE action = '{action}' AND resource_id = '{file_id}'")
            if said:
                break
            time.sleep(0.5)
        assert said == "success", said or "no record of the download's end"
    finally:
        admin.delete_vault(vault["id"])
