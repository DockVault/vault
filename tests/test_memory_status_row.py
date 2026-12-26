"""The dashboard's "Memory in use" row: what GET /detection/memory answers, and what static/js/app.js
(updateMemoryStatus) draws from it. The page's own functions run in Node, as in test_detection_status_row.py."""
import inspect
import json
import os
import shutil
import subprocess

import pytest

from _bare_api_env import set_bare_api_env
from test_detection_status_row import ROOT, _fn

pytestmark = pytest.mark.unit

MiB = 1024 * 1024
PAGE = """
const badge = { textContent: '' };
const document = { getElementById: (id) => id === 'status-memory' ? badge : null };
const asked = [];
"""


def _row(answer=None, *, refused=False):
    """What the row says for ``answer`` (or for a request that fails), and what the page asked for."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    reply = "throw new Error('refused');" if refused else f"return {json.dumps(answer)};"
    body = (PAGE + _fn("formatBytes") + _fn("updateMemoryStatus", "async function")
            + f"async function apiRequest(path, options) {{ asked.push([path, options]); {reply} }}\n"
            + "updateMemoryStatus().then(() => console.log(JSON.stringify([badge.textContent, asked])));\n")
    done = subprocess.run([node, "-"], input=body, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_the_row_says_how_much_is_in_use_of_how_much():
    assert _row({"known": True, "used": 402 * MiB, "limit": 4096 * MiB}) == [
        "402 MB of 4 GB", [["/detection/memory", {"silent": True}]]]


@pytest.mark.parametrize("how", [{"answer": {"known": False}}, {"refused": True}, {}])
def test_memory_that_could_not_be_read_is_unknown(how):
    assert _row(**how)[0] == "Unknown"


def test_the_route_is_for_an_interactive_administrator():
    set_bare_api_env()
    from app.api import tripwire_router as routes
    from app.api.user_management_api import require_interactive_admin
    assert inspect.signature(routes.memory_status).parameters["current_user"].default.dependency is \
        require_interactive_admin


@pytest.mark.parametrize("used, own, host, answer", [
    (402, 512, 16384, {"known": True, "used": 402 * MiB, "limit": 512 * MiB}),
    (402, 4096, 2048, {"known": True, "used": 402 * MiB, "limit": 2048 * MiB}),    # more than the host has
    (402, None, 2048, {"known": True, "used": 402 * MiB, "limit": 2048 * MiB}),    # no limit of its own
    (402, 512, None, {"known": True, "used": 402 * MiB, "limit": 512 * MiB}),
    (402, None, None, {"known": False}),
    (None, 512, 16384, {"known": False}),
])
def test_the_route_answers_with_the_limit_that_holds(monkeypatch, used, own, host, answer):
    set_bare_api_env()
    from app.api import tripwire_router as routes
    from app.core import memory_limit
    for name, value in (("vault_in_use", used), ("container_limit", own), ("host_total", host)):
        monkeypatch.setattr(memory_limit, name, lambda value=value: value and value * MiB)
    assert routes.memory_status(current_user=None) == answer
