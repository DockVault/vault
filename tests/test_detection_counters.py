"""What the leak detector counted since the web server started, on the Decoys card.

The detector keeps its counts in the memory of each process: the detections' fields refused, the outputs that failed,
the detections that named no detector (app/core/tripwire.py), the response filter's faults, the reports it dropped,
the responses it did not read and those it read as they passed (app/core/response_tripwire.py), and the readings of
the decoys' epochs that failed (app/core/tripwire_decoys.py). GET /detection/counters hands them to an interactive
administrator, the decoys' own guard, grouped as what went wrong and what is not read by design; the card draws both.
The web server is one process (one uvicorn worker, the application passed as an object), so its counts are the whole
web server's; a process that is not the web server (the administration on demand) says it reads none here.
"""
import ast
import inspect
import json
import os
import shutil
import subprocess
from collections import Counter
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import tripwire_router as routes  # noqa: E402
from app.core import response_tripwire as rt  # noqa: E402
from app.core import tripwire  # noqa: E402
from app.core import tripwire_decoys as decoys  # noqa: E402
from app.core import tripwire_heartbeat as hb  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / "static" / "js" / "settings-decoys.js").read_text(encoding="utf-8")


@pytest.fixture
def counted(monkeypatch):
    """Fresh counters with a count in each, and this process beating as the web server."""
    fresh = {"REFUSED": Counter({"route": 2}), "FAILURES": Counter({"email": 1}), "UNKNOWN": Counter({"nobody": 1})}
    for name, value in fresh.items():
        monkeypatch.setattr(tripwire, name, value)
    for name, value in {"FAULTS": Counter({"read": 3}), "DROPPED": Counter({"reports": 1, "detections": 4}),
                        "UNREAD": Counter({"exempt": 7, "encoded": 2}),
                        "STREAMED": Counter({"stream": 5})}.items():
        monkeypatch.setattr(rt, name, value)
    monkeypatch.setattr(decoys, "REFRESH_FAILURES", Counter({"OperationalError": 1}))
    monkeypatch.setattr(hb, "_web_beater", object())


WHOLE = {"watched": True,
         "went_wrong": {"refused": {"route": 2}, "failures": {"email": 1}, "unknown": {"nobody": 1},
                        "faults": {"read": 3}, "dropped": {"reports": 1, "detections": 4},
                        "refresh_failures": {"OperationalError": 1}},
         "not_read": {"unread": {"exempt": 7, "encoded": 2}, "streamed": {"stream": 5}}}


def test_the_counters_are_every_count_grouped_and_a_copy(counted):
    """Mutations: a group left out, or a counter in the other group; caught by the whole answer. The live counter
    handed out rather than a copy: a change to the answer reaches the count; caught."""
    out = routes.detection_counters(current_user=None)
    assert out == WHOLE
    out["went_wrong"]["faults"]["read"] = 100
    out["not_read"]["unread"]["exempt"] = 100
    assert routes.detection_counters(current_user=None) == WHOLE
    json.dumps(out)


def test_a_process_that_is_not_the_web_server_says_it_reads_none_here(counted, monkeypatch):
    """The administration served on demand counts only what passed through it: shown as the whole, it would be a
    part. It answers that it reads none, and gives no count."""
    monkeypatch.setattr(hb, "_web_beater", None)
    assert routes.detection_counters(current_user=None) == {"watched": False, "went_wrong": {}, "not_read": {}}


def test_nothing_counted_is_empty_groups(monkeypatch):
    for name in ("REFUSED", "FAILURES", "UNKNOWN"):
        monkeypatch.setattr(tripwire, name, Counter())
    for name in ("FAULTS", "DROPPED", "UNREAD", "STREAMED"):
        monkeypatch.setattr(rt, name, Counter())
    monkeypatch.setattr(decoys, "REFRESH_FAILURES", Counter())
    monkeypatch.setattr(hb, "_web_beater", object())
    out = routes.detection_counters(current_user=None)
    assert out["watched"] is True
    assert all(v == {} for v in out["went_wrong"].values()) and all(v == {} for v in out["not_read"].values())


def test_the_route_has_the_decoys_guard_and_is_an_administrators():
    from app.core.surfaces import ADMIN, ROUTES
    route = next(r for r in routes.router.routes if getattr(r, "path", "") == "/detection/counters")
    assert route.methods == {"GET"}
    guard = inspect.signature(routes.list_decoys).parameters["current_user"].default.dependency
    assert inspect.signature(routes.detection_counters).parameters["current_user"].default.dependency is guard
    assert ROUTES["GET /detection/counters"] == ADMIN


def test_the_web_server_is_one_process_so_its_counts_are_the_whole():
    """uvicorn runs more than one worker only for an application given as an import string, and refuses to start with
    an object (WEB_CONCURRENCY included). The web server passes the object and asks for no workers; the combined
    launcher starts it once. Mutations: an import string passed, or workers asked for: caught."""
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    calls = [n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Call)
             and getattr(n.func, "attr", None) == "run" and getattr(n.func.value, "id", None) == "uvicorn"]
    assert len(calls) == 1
    (call,) = calls
    assert isinstance(call.args[0], ast.Name) and call.args[0].id == "app"
    assert not [k for k in call.keywords if k.arg in ("workers", "reload")]
    from app.api import api_server
    assert not {"workers", "reload"} & set(api_server.uvicorn_options(host="127.0.0.1", port=8000))
    launcher = (ROOT / "run_combined.py").read_text(encoding="utf-8")
    assert launcher.count('"app.api.api_server"') == 1


# --------------------------------------------------------------------------- the card

PAGE = """
const known = {};
function node(tag) {
    return { tag, id: '', className: '', textContent: '', children: [],
             appendChild(c) { this.children.push(c); return c; },
             replaceChildren() { this.children = []; },
             after(other) { known[other.id] = other; this.next = other; } };
}
const document = { createElement: node, getElementById: (id) => known[id] || null };
function text(n) { let out = n.textContent; n.children.forEach((c) => { out += text(c); }); return out; }
function lines(n, out) {
    if (n.tag === 'li' || n.tag === 'p' || n.tag === 'h4' || n.tag === 'h5') { out.push(text(n)); return out; }
    n.children.forEach((c) => lines(c, out));
    return out;
}
"""


def _fn(name: str) -> str:
    start = JS.index(f"\n    function {name}(") + 1
    return JS[start:JS.index("\n    }\n", start) + 7]


def _const(name: str) -> str:
    start = JS.index(f"\n    const {name} = ") + 1
    return JS[start:JS.index("\n    };\n", start) + 8]


def _drawn(counters):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    body = (PAGE + _const("COUNTED") + _const("COUNTED_KEYS")
            + "".join(_fn(name) for name in ("el", "byId", "counterLine", "renderCounters"))
            + f"const S = {{ counters: {json.dumps(counters)} }};\n"
            + "const list = node('div');\nrenderCounters(list);\nconst box = list.next;\n"
            + "console.log(JSON.stringify({id: box.id, lines: lines(box, [])}));\n")
    done = subprocess.run([node, "-"], input=body, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_the_card_shows_what_went_wrong_and_what_is_not_read_by_design():
    drawn = _drawn(WHOLE)
    assert drawn["id"] == "decoys-counters"
    assert drawn["lines"] == [
        "Since this server started",
        "What went wrong",
        "Detection fields refused: route 2",
        "Detection outputs that failed: the email 1",
        "Detections that named no detector: nobody 1",
        "Faults of the response filter: reading a response 3",
        "Reports dropped while too many waited: reports 1, detections they held 4",
        "Readings of the decoys that failed: OperationalError 1",
        "Not read, by design",
        "Responses not read: exempt (a file's bytes, a rendered preview, an export) 7, compressed 2",
        "Responses read as they passed, not held: no length given 5",
        "Counts of this web server since it last started; the SFTP server keeps its own.",
    ]


def test_the_card_says_nothing_went_wrong_and_every_response_was_read_whole():
    empty = {"watched": True, "went_wrong": {k: {} for k in WHOLE["went_wrong"]},
             "not_read": {k: {} for k in WHOLE["not_read"]}}
    assert _drawn(empty)["lines"] == [
        "Since this server started", "What went wrong", "Nothing went wrong.", "Not read, by design",
        "Every response was read whole.",
        "Counts of this web server since it last started; the SFTP server keeps its own."]


@pytest.mark.parametrize("counters, said", [
    ({"watched": False, "went_wrong": {}, "not_read": {}},
     "Not read here: these are the web server's counts. Open this page at the vault's web address to see them."),
    (None, "The counters could not be read."),
], ids=["not-the-web-server", "unread"])
def test_the_card_says_when_it_has_no_counts_to_show(counters, said):
    assert _drawn(counters)["lines"] == ["Since this server started", said]


def test_a_key_the_card_does_not_know_is_shown_as_it_came_and_text_only():
    drawn = _drawn({"watched": True, "went_wrong": {"faults": {"<b>new</b>": 1}}, "not_read": {}})
    assert "Faults of the response filter: <b>new</b> 1" in drawn["lines"]
    assert "innerHTML" not in JS


def test_the_card_reads_the_counters_and_draws_them_last():
    assert "apiRequest('/detection/counters', { silent: true })" in JS
    render = _fn("render")
    assert render.index("renderExpected(alerts || box)") < render.index("renderCounters(")
