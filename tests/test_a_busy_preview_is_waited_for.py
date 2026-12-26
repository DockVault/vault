"""The Render view of a preview while the vault is busy: the page says so and asks again, as for the preview itself.

The vault answers a render that found no place in time with 503 and the time to come back (app/core/preview_render.py).
Only an answer about the file itself, such as a file that takes too long to render, stands at once. Runs the page's own
``_buildRenderablePreview`` (static/js/app.js) under Node.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _fetch_when_free import with_it

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
BUILD = re.search(r"^function _buildRenderablePreview\(.*?^\}\n", APP, re.M | re.S).group(0)

PAGE = """
class El {
    constructor(tag) { this.tag = tag; this.kids = []; this.on = {}; this.textContent = ''; }
    append(...kids) { this.kids.push(...kids); }
    appendChild(kid) { this.kids.push(kid); return kid; }
    addEventListener(name, does) { this.on[name] = does; }
    setAttribute(name, value) { this[name] = value; }
}
globalThis.document = { createElement: (tag) => new El(tag) };
const API_BASE = '', state = {}, errors = [], waits = [], labels = [], asked = [];
let open = true;
globalThis.showError = (text) => errors.push(text);
const realTimeout = setTimeout;
globalThis.setTimeout = (does, ms) => {
    waits.push(ms); labels.push(toggle.textContent);
    if (CLOSES) open = false;
    return realTimeout(does, 0);
};
globalThis.fetch = async (url, opts) => {
    asked.push([url, opts.headers]);
    const [status, body, after] = ANSWERS[Math.min(asked.length, ANSWERS.length) - 1];
    const headers = { get: (name) => (name === 'Retry-After' ? after || null : null) };
    return { status, ok: status === 200, headers, json: async () => body };
};
const box = _buildRenderablePreview('f1', 'a.md', new El('pre'), () => ({ 'X-One': '1' }), 'v1', () => open);
const toggle = box.kids[0].kids[0];
toggle.on.click().then(() => console.log(JSON.stringify({
    asked, errors, waits, labels, label: toggle.textContent, disabled: toggle.disabled,
    shown: box.kids.filter((k) => k.tag === 'iframe').map((k) => [k.srcdoc, k.sandbox]) })));
"""
BUSY = [503, {"detail": "The vault is busy with this right now. Try again in a moment.", "reason": "busy"}, "5"]
DONE = [200, {"html": "<p>done</p>", "kind": "markdown"}]
NEVER = [400, {"detail": "Rendered preview is not available for this file."}]


def _render(*answers, closes=False):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    given = f"const ANSWERS = {json.dumps(answers)}, CLOSES = {json.dumps(closes)};\n"
    done = subprocess.run([node, "-"], input=with_it(given + BUILD + PAGE), capture_output=True, text=True,
                          encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_a_busy_vault_is_asked_again_and_the_document_is_shown():
    got = _render(BUSY, BUSY, DONE)
    assert got["asked"] == [["/vaults/v1/files/f1/preview-render", {"X-One": "1"}]] * 3
    assert len(got["waits"]) == 2 and all(5000 <= wait <= 7500 for wait in got["waits"]), got["waits"]
    assert all("busy" in label for label in got["labels"]), got["labels"]      # said while it waits
    assert got["shown"] == [["<p>done</p>", ""]] and got["errors"] == []
    assert got["label"] == "View raw" and got["disabled"] is False


def test_a_vault_that_stays_busy_says_so_and_never_that_the_file_cannot_be_shown():
    got = _render(BUSY)
    assert len(got["asked"]) == 5 and got["shown"] == []
    assert got["errors"] == [BUSY[1]["detail"]]
    assert got["label"] == "Render" and got["disabled"] is False, "it can be asked for again"


def test_a_preview_closed_meanwhile_is_not_asked_for_again_and_says_nothing():
    got = _render(BUSY, DONE, closes=True)
    assert len(got["asked"]) == 1 and got["shown"] == [] and got["errors"] == []


def test_an_answer_about_the_file_itself_stands_at_once():
    got = _render(NEVER)
    assert len(got["asked"]) == 1 and got["waits"] == [] and got["errors"] == [NEVER[1]["detail"]]
