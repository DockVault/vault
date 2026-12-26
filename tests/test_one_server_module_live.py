"""A running server is one module: what it says of its own work is the same whichever way it is asked.

The containers start the web server as a program, and part of the application imports it by its name as it runs. While
that loaded a second server module, a request that came through it saw that module's own, empty counts: with a download
running, GET /activity/summary said one transfer, and the same question with a filter typed in, which the page posts to
/activity/summary/search, said none.

One download is held open by a client that does not read; both ways of asking, and GET /activity/now, must count it.
Checked on the server as its image starts it, which a test that imports the module cannot do
(tests/test_one_server_module.py starts it as a program, without a container).
"""
import os
import time

import pytest

from app.core.transfer_census import PUBLISH_SECONDS
from conftest import personal, unique
from test_copies_on_the_transfer_ceiling_live import BASE, HELD_SIZE, MB, _payload, _session, _SmallWindow, _upload

pytestmark = pytest.mark.integration


def _asked(admin, method, path, **kw):
    r = getattr(admin, method)(path, **kw)
    assert r.status_code == 200, r.text
    said = r.json()
    return said.get("now") or said


def test_a_running_transfer_is_counted_whichever_way_the_activity_page_asks(admin):
    vault = admin.create_vault(name=unique("one-module"))
    try:
        # More than the sockets and the port's proxy between the server and this client can take in.
        file_id = _upload(admin, vault["id"], "held.bin", _payload(os.urandom(16), HELD_SIZE)[0])
        s = _session(admin)
        s.mount("http://", _SmallWindow())
        s.mount("https://", _SmallWindow())
        with s.get(f"{BASE}/vaults/{vault['id']}/files/{file_id}/download", stream=True, timeout=600) as held:
            assert held.status_code == 200
            next(held.iter_content(MB))
            # The administration on demand is a process of its own, told of the others' transfers every five seconds.
            time.sleep(2 * PUBLISH_SECONDS if personal() else 1)
            counts = {
                "the panel": _asked(admin, "get", "/activity/now"),
                "the summary": _asked(admin, "get", "/activity/summary"),
                "the summary with a filter typed": _asked(admin, "post", "/activity/summary/search",
                                                          json={"range": "24h", "user": "nobody-of-this-name"}),
            }
        in_flight = {way: now["transfers_in_flight"] for way, now in counts.items()}
        assert all(n >= 1 for n in in_flight.values()), in_flight
        in_progress = {way: now["transfers_in_progress"] for way, now in counts.items()}
        assert all(n >= 1 for n in in_progress.values()), in_progress
    finally:
        admin.delete_vault(vault["id"])
