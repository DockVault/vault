"""The dashboard's "Leak detection" row, drawn by static/js/app.js (updateDetectionStatus) from GET /detection/status.

The row says Running, Not running (with a line for each server whose heartbeat is missing: since when, and when it
was last seen), Unknown (Redis could not be read, or the status could not be fetched), or Not read here (a process
that reads no heartbeat). The page's own functions run in Node, lifted from app.js, with the page's two elements and
the API call stood in for; dates are shown as ISO text so the test does not depend on the machine's locale.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")

PAGE = """
const known = {};
for (const id of ['status-detection', 'status-detection-reason']) {
    known[id] = { id, className: 'badge badge-secondary', textContent: '\\u2014', hidden: id.endsWith('reason') };
}
const document = { getElementById: (id) => known[id] || null };
Date.prototype.toLocaleString = function () { return this.toISOString(); };
const asked = [];
"""


def _fn(name: str, prefix: str = "function") -> str:
    start = JS.index(f"\n{prefix} {name}(") + 1
    return JS[start:JS.index("\n}\n", start) + 3]


def _row(answer=None, *, refused=False):
    """What the row shows for ``answer`` (or for a status request that fails): the badge's text and class, the
    reason's text and whether it is hidden, and what the page asked for."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    reply = ("throw new Error('refused');" if refused else f"return {json.dumps(answer)};")
    body = (PAGE + _fn("parseServerTime") + _fn("formatServerTime")
            + _fn("updateDetectionStatus", "async function")
            + f"async function apiRequest(path, options) {{ asked.push([path, options]); {reply} }}\n"
            + "updateDetectionStatus().then(() => console.log(JSON.stringify({"
            + "badge: known['status-detection'].textContent, cls: known['status-detection'].className, "
            + "reason: known['status-detection-reason'].textContent, "
            + "hidden: known['status-detection-reason'].hidden, asked})));\n")
    done = subprocess.run([node, "-"], input=body, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def _beat(server, state, last_seen=None, missing_since=None):
    return {"server": server, "state": state, "last_seen": last_seen, "missing_since": missing_since}


def test_every_heartbeat_there_or_not_yet_missing_is_running():
    """A heartbeat absent for less than its grace (waiting) is not yet missing. Mutation: missing shown as Running,
    or waiting counted as missing; caught here and below."""
    shown = _row({"watched": True, "heartbeats": [_beat("web", "fresh"), _beat("sftp", "waiting")]})
    assert (shown["badge"], shown["cls"], shown["reason"], shown["hidden"]) == (
        "Running", "badge badge-success", "", True)
    assert shown["asked"] == [["/detection/status", {"silent": True}]]


def test_a_missing_heartbeat_says_which_server_since_when_and_when_it_was_last_seen():
    """Each missing server by its name (the SFTP server, not "sftp"), with and without a last sighting; a server
    the page does not know is "server"; an unknown state beside a missing one does not hide it."""
    shown = _row({"watched": True, "heartbeats": [
        _beat("web", "missing", "2026-12-15T08:50:00", "2026-12-15T10:00:00"),
        _beat("sftp", "missing", None, "2026-12-15T10:05:00+00:00"),
        _beat("other", "missing"),
        _beat("web", "unknown")]})
    assert (shown["badge"], shown["cls"], shown["hidden"]) == ("Not running", "badge badge-warning", False)
    assert shown["reason"] == (
        "The web server's detection heartbeat has been missing since 2026-12-15T10:00:00.000Z "
        "(last seen 2026-12-15T08:50:00.000Z). "
        "The SFTP server's detection heartbeat has been missing since 2026-12-15T10:05:00.000Z "
        "(not seen since this server started). "
        "The server's detection heartbeat has been missing since a while (not seen since this server started).")


def test_a_heartbeat_redis_could_not_read_is_unknown():
    shown = _row({"watched": True, "heartbeats": [_beat("web", "fresh"), _beat("sftp", "unknown")]})
    assert (shown["badge"], shown["cls"], shown["hidden"]) == ("Unknown", "badge badge-secondary", False)
    assert shown["reason"] == "The cache (Redis) could not be read, so it is not known whether detection runs."


@pytest.mark.parametrize("answer", [{"watched": False, "heartbeats": [_beat("web", "missing")]}, None],
                         ids=["not-watched", "no-answer"])
def test_a_process_that_reads_no_heartbeat_says_so_whatever_the_heartbeats_say(answer):
    shown = _row(answer)
    assert (shown["badge"], shown["cls"], shown["hidden"]) == ("Not read here", "badge badge-secondary", False)
    assert shown["reason"] == ("Leak detection is watched by the web server, not by this administration "
                               "process.")


def test_a_status_that_cannot_be_fetched_is_unknown_with_no_reason():
    shown = _row(refused=True)
    assert (shown["badge"], shown["cls"], shown["reason"], shown["hidden"]) == (
        "Unknown", "badge badge-secondary", "", True)
