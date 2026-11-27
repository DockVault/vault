"""The email template editor's preview outlasts a busy answer.

The preview is drawn from the server's sanitized copy of the template (POST /email/templates/preview). A busy
answer (503: the server's cache or database was briefly unavailable) used to blank it as any failure did, so the
editor showed nothing until the next keystroke. It now keeps the preview drawn last and asks once more a moment
later; any other failure, or a busy answer to that second ask, still blanks it. Every other ask (an edit, opening
a template, switching the view) gets its own second ask. Closing the editor drops a second ask still waiting. The
shipped functions run under Node, lifted out of static/js/app.js verbatim, against stand-ins for the page.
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
          + _block("async function refreshTemplatePreview(retry = false) {", "\n}\n")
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
// Runs what is waiting (the one timer the page holds) and returns the wait it was set for.
const fire = async () => {
    const [[id, [fn, ms]]] = [...pending.entries()];
    pending.delete(id);
    await fn();
    return ms;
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


def test_a_busy_answer_keeps_the_preview_and_asks_once_more():
    out = _node("""
answers = [{ status: 503 }, { html: '<p>fresh</p>' }];
await refreshTemplatePreview();
const kept = frame.srcdoc, waits = waiting();
await fire();
process.stdout.write(JSON.stringify({ kept, waits, now: frame.srcdoc, asked, left: waiting() }));
""")
    assert out == {"kept": "drawn before", "waits": [1500], "now": "<p>fresh</p>", "asked": 2, "left": []}, out


def test_a_busy_answer_to_the_second_ask_or_any_other_failure_blanks_it():
    out = _node("""
answers = [{ status: 503 }, { status: 503 }];
await refreshTemplatePreview();
await fire();
const twice = [frame.srcdoc, waiting()];
frame.srcdoc = 'drawn before';
answers = [{ status: 400 }];
await refreshTemplatePreview();
process.stdout.write(JSON.stringify({ twice, refused: [frame.srcdoc, waiting()] }));
""")
    assert out == {"twice": ["", []], "refused": ["", []]}, out


@pytest.mark.parametrize("how", ["an edit", "a direct ask"])
def test_every_ask_after_two_busy_answers_gets_its_own_second_ask(how):
    """An edit (scheduled) or opening another template, switching the view, loading another's text (asked
    directly): each is a new ask, whatever the asks before it ended with."""
    ask = ("scheduleTemplatePreview(); await fire();" if how == "an edit" else "await refreshTemplatePreview();")
    out = _node("""
answers = [{ status: 503 }, { status: 503 }, { status: 503 }, { html: '<p>b</p>' }];
await refreshTemplatePreview(); await fire();
frame.srcdoc = 'drawn before';
""" + ask + """
const waits = waiting();
await fire();
process.stdout.write(JSON.stringify({ waits, now: frame.srcdoc }));
""")
    assert out == {"waits": [1500], "now": "<p>b</p>"}, out


def test_closing_the_editor_drops_a_second_ask_still_waiting():
    out = _node("""
answers = [{ status: 503 }];
await refreshTemplatePreview();
const before = waiting();
closeTemplateEditor();
process.stdout.write(JSON.stringify({ before, after: waiting(), asked, hidden: editor.hidden }));
""")
    assert out == {"before": [1500], "after": [], "asked": 1, "hidden": True}, out
