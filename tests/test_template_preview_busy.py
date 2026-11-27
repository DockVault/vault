"""The email template editor's preview outlasts a busy answer.

The preview is drawn from the server's sanitized copy of the template (POST /email/templates/preview). A busy
answer (503: the server's cache or database was briefly unavailable) used to blank it as any failure did, so the
editor showed nothing until the next keystroke. It now keeps the preview drawn last and asks once more a moment
later; any other failure, or a second busy answer, still blanks it. The shipped functions run under Node, lifted
out of static/js/app.js verbatim, against stand-ins for the page.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _block(head: str, end: str) -> str:
    start = APP.index(head)
    return APP[start:APP.index(end, start) + len(end)]


LIFTED = (_block("let _etPreviewTimer = null;", "\n")
          + _block("let _etPreviewRetried = false;", "\n")
          + _block("async function refreshTemplatePreview() {", "\n}\n")
          + _block("function scheduleTemplatePreview() {", "\n}\n"))

STUBS = """
const frame = { srcdoc: 'drawn before' };
const fields = { 'et-preview': frame, 'et-body': { value: '<p>x</p>' }, 'et-subject': { value: 's' } };
const document = { getElementById: (id) => fields[id] };
const timers = []; let asked = 0;
const setTimeout = (fn, ms) => { timers.push([fn, ms]); return timers.length; };
const clearTimeout = () => {};
let answers = [];
const apiRequest = async () => {
    asked++;
    const a = answers.shift();
    if (a.status) { const e = new Error('no'); e.status = a.status; throw e; }
    return a;
};
"""


def _node(body: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=STUBS + LIFTED + body, capture_output=True, text=True,
                          encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_a_busy_answer_keeps_the_preview_and_asks_once_more():
    out = _node("""
(async () => {
    answers = [{ status: 503 }, { html: '<p>fresh</p>' }];
    await refreshTemplatePreview();
    const kept = frame.srcdoc, waits = timers.map(([, ms]) => ms);
    await timers.shift()[0]();
    process.stdout.write(JSON.stringify({ kept, waits, now: frame.srcdoc, asked }));
})();
""")
    assert out == {"kept": "drawn before", "waits": [1500], "now": "<p>fresh</p>", "asked": 2}, out


def test_a_second_busy_answer_or_any_other_failure_blanks_it():
    out = _node("""
(async () => {
    answers = [{ status: 503 }, { status: 503 }];
    await refreshTemplatePreview();
    await timers.shift()[0]();
    const twice = [frame.srcdoc, timers.length];
    frame.srcdoc = 'drawn before';
    scheduleTemplatePreview();
    timers.length = 0;
    answers = [{ status: 400 }];
    await refreshTemplatePreview();
    process.stdout.write(JSON.stringify({ twice, refused: [frame.srcdoc, timers.length] }));
})();
""")
    assert out == {"twice": ["", 0], "refused": ["", 0]}, out


def test_an_edit_after_a_busy_answer_may_be_asked_again_after_its_own_busy_answer():
    out = _node("""
(async () => {
    answers = [{ status: 503 }, { html: '<p>a</p>' }, { status: 503 }, { html: '<p>b</p>' }];
    await refreshTemplatePreview(); await timers.shift()[0]();
    scheduleTemplatePreview(); timers.length = 0;
    await refreshTemplatePreview();
    const waits = timers.map(([, ms]) => ms);
    await timers.shift()[0]();
    process.stdout.write(JSON.stringify({ waits, now: frame.srcdoc }));
})();
""")
    assert out == {"waits": [1500], "now": "<p>b</p>"}, out
