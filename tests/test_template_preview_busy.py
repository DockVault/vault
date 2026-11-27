"""The email template editor's preview outlasts a busy answer.

The preview is drawn from the server's sanitized copy of the template (POST /email/templates/preview). A busy
answer (503: the server's cache or database was briefly unavailable) used to blank it as any failure did, so the
editor showed nothing until the next keystroke. It now keeps the preview drawn last; any other failure still blanks
it. Nothing is sent again by itself after a busy answer (the page's rule: tests/test_ui_busy_answer.py): the next
edit or change of view asks again. Closing the editor drops an ask still waiting. The shipped functions run under
Node, lifted out of static/js/app.js verbatim, against stand-ins for the page.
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
          + _block("async function refreshTemplatePreview() {", "\n}\n")
          + _block("function scheduleTemplatePreview() {", "\n}\n")
          + _block("function closeTemplateEditor() {", "\n}\n"))

STUBS = """
const frame = { srcdoc: 'drawn before' };
const editor = { hidden: false };
const fields = { 'et-preview': frame, 'et-body': { value: '<p>x</p>' }, 'et-subject': { value: 's' },
                 'email-template-editor': editor };
const document = { getElementById: (id) => fields[id] };
let pending = new Map(); let next = 1; let asked = 0;
const setTimeout = (fn, ms) => { const id = next++; pending.set(id, [fn, ms]); return id; };
const clearTimeout = (id) => { pending.delete(id); };
let _editingTemplateId = 'a';
const closeDynMenu = () => {}, closeLoadFromMenu = () => {};
let answers = [];
const apiRequest = async () => {
    asked++;
    const a = answers.shift();
    if (a.status) { const e = new Error('no'); e.status = a.status; throw e; }
    return a;
};
const fire = async () => {
    const [[id, [fn]]] = [...pending.entries()];
    pending.delete(id);
    await fn();
};
const waiting = () => [...pending.values()].map(([, ms]) => ms);
"""


def _node(body: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=STUBS + LIFTED + "(async () => {" + body + "})();",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_a_busy_answer_keeps_the_preview_and_sends_nothing_again():
    out = _node("""
answers = [{ status: 503 }];
await refreshTemplatePreview();
process.stdout.write(JSON.stringify({ kept: frame.srcdoc, waiting: waiting(), asked }));
""")
    assert out == {"kept": "drawn before", "waiting": [], "asked": 1}, out


def test_any_other_failure_blanks_it():
    out = _node("""
answers = [{ status: 400 }];
await refreshTemplatePreview();
process.stdout.write(JSON.stringify({ now: frame.srcdoc, waiting: waiting() }));
""")
    assert out == {"now": "", "waiting": []}, out


def test_the_next_edit_after_a_busy_answer_asks_again_and_draws():
    out = _node("""
answers = [{ status: 503 }, { html: '<p>fresh</p>' }];
await refreshTemplatePreview();
scheduleTemplatePreview();
const waits = waiting();
await fire();
process.stdout.write(JSON.stringify({ waits, now: frame.srcdoc, asked }));
""")
    assert out == {"waits": [400], "now": "<p>fresh</p>", "asked": 2}, out


def test_closing_the_editor_drops_an_ask_still_waiting():
    out = _node("""
scheduleTemplatePreview();
const before = waiting();
closeTemplateEditor();
process.stdout.write(JSON.stringify({ before, after: waiting(), asked, hidden: editor.hidden }));
""")
    assert out == {"before": [400], "after": [], "asked": 0, "hidden": True}, out
