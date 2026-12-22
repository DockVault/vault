"""The Decoys card lists the detections marked expected that are in force: what each matches, who added it, when it was
added and when it expires (static/js/settings-decoys.js, renderExpected). An entry that expired is left out, and a list
that cannot be read says so. The functions are the SHIPPED ones, lifted out of the script verbatim and run under Node
with a small stand-in for the page; what the browser draws is the UI lane.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / "static" / "js" / "settings-decoys.js").read_text(encoding="utf-8")

# A stand-in for the page: elements that keep their children, text and id; getElementById finds those put in.
PAGE = """
const known = {};
function node(tag) {
    return { tag, id: '', className: '', textContent: '', children: [],
             appendChild(c) { this.children.push(c); return c; },
             replaceChildren() { this.children = []; },
             after(other) { known[other.id] = other; this.next = other; } };
}
const document = { createElement: node, getElementById: (id) => known[id] || null };
// people.js, which is not under test here.
const People = { name: (username) => Object.assign(node('span'), { textContent: username }) };
function text(n) { let out = n.textContent; n.children.forEach((c) => { out += text(c); }); return out; }
function rows(n, out) {
    if (n.tag === 'tr') { const row = []; n.children.forEach((c) => row.push(text(c))); out.push(row); }
    n.children.forEach((c) => rows(c, out));
    return out;
}
"""


def _fn(name: str) -> str:
    """One function of the script, verbatim, up to its closing brace."""
    start = JS.index(f"\n    function {name}(") + 1
    return JS[start:JS.index("\n    }\n", start) + 7]


def _drawn(expected):
    """What renderExpected draws for ``expected`` (the list's entries, or None when it could not be read): the box's
    id, its heading, its rows (the head first, each a list of its texts) and its text."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    body = (PAGE + "".join(_fn(name) for name in ("el", "byId", "when", "matchText", "canWrite", "renderWriting",
                                                             "renderExpected"))
            + f"const S = {{ expected: {json.dumps(expected)} }};\n"
            + "const list = node('div');\nrenderExpected(list);\nconst box = list.next;\n"
            + "console.log(JSON.stringify({id: box.id, heading: text(box.children[0]), rows: rows(box, []), "
            + "text: text(box), when: (S.expected || []).reduce((all, e) => all.concat([[when(e.created_at), "
            + "when(e.expires_at)]]), [])}));\n")
    done = subprocess.run([node, "-"], input=body, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ))
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.strip(), "the harness wrote nothing"
    return json.loads(done.stdout)


LIVE = {"id": "e1", "detector": "response_hit", "label": "Decoy value in a response",
        "match": {"decoy_id": "env-variable", "route": "/notes/{note_id}"}, "reason": "the nightly scan",
        "created_by": "ada", "created_at": "2026-12-01T08:00:00Z", "expires_at": "2027-03-01T08:00:00Z",
        "expired": False}
GONE = dict(LIVE, id="e2", label="An entry that ran out", expired=True)
ORPHAN = dict(LIVE, id="e3", detector="decoy_presented", label=None, match={"client_ip": "203.0.113.9"},
              created_by=None)


def test_each_entry_in_force_shows_what_it_matches_who_added_it_and_when_it_expires():
    drawn = _drawn([LIVE, GONE, ORPHAN])
    assert drawn["id"] == "decoys-expected" and drawn["heading"] == "Detections marked expected"
    head, *rows = drawn["rows"]
    assert head == ["Detector", "Matches", "Added by", "Added", "Expires"]
    added, ends = drawn["when"][0]
    assert rows == [
        ["Decoy value in a response", "decoy_id env-variable; route /notes/{note_id}", "ada", added, ends],
        ["decoy_presented", "client_ip 203.0.113.9", "An account since deleted", added, ends]]
    assert "An entry that ran out" not in drawn["text"] and "the nightly scan" not in drawn["text"]


@pytest.mark.parametrize("expected, said", [
    ([], "No detection is marked expected."),
    ([GONE], "No detection is marked expected."),
    (None, "The detections marked expected could not be read."),
], ids=["none", "only-expired", "unread"])
def test_no_entry_in_force_or_a_list_that_cannot_be_read_is_said(expected, said):
    drawn = _drawn(expected)
    assert drawn["rows"] == [] and drawn["text"] == "Detections marked expected" + said


def test_the_card_reads_the_list_and_draws_it_below_the_decoys():
    assert "apiRequest('/detection/expected', { silent: true })" in JS
    render = _fn("render")
    # Below the decoys, and below the detections' alerts when those are shown.
    assert render.index("box.appendChild(renderTable(S.page))") < render.index("renderAlerts(box)") \
        < render.index("renderExpected(alerts || box)")
