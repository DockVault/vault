"""The Activity page's integrity strip holds the room of its line while its status is read (static/js/audit-integrity.js,
hold), so the list below does not move down when the status arrives, and takes it away again when the status cannot
be read. Run under Node on the shipped script; tests/test_ui_activity_integrity_strip.py measures it in a browser,
in both skins."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

PAGE = r"""
global.window = global;
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const section = document.createElement('section'); section.id = 'activity-section';
section.classList.add('active'); document.body.appendChild(section);
const box = document.createElement('div'); box.id = 'act-integrity'; box.hidden = true; section.appendChild(box);
let answer;
global.apiRequest = (path) => new Promise((resolve, reject) => { answer = { path, resolve, reject }; });
window.initActivity = async () => 'listed';
window.resetActivity = () => 'reset';
require('./static/js/audit-integrity.js');
const tick = () => new Promise((r) => setTimeout(r, 0));
const look = () => ({ hidden: box.hidden, state: box.dataset.state || null, busy: box.getAttribute('aria-busy'),
    text: box.textContent, hold: box.querySelectorAll('.act-integrity-hold').map((n) => n.getAttribute('aria-hidden')) });
const seen = {};
(async () => {
    seen.out = await window.initActivity();
    seen.held = look(); seen.asked = answer && answer.path;
    answer.resolve({ head: 'dvchain1:1:ab', sealed_through: null, failures: [], warnings: [], stopped: null });
    await tick();
    seen.drawn = look();
    await window.initActivity();
    seen.heldAgain = look();
    answer.reject(new Error('refused'));
    await tick(); await tick();
    seen.failed = look();
    await window.initActivity();
    window.resetActivity();
    seen.reset = look();
    section.classList.add('is-blocked');
    answer = null;
    await window.initActivity();
    seen.blocked = Object.assign(look(), { asked: answer !== null });
    console.log(JSON.stringify(seen));
})().catch((e) => { console.error(e); process.exit(1); });
"""


def test_the_strip_holds_its_line_while_read_and_goes_when_the_status_cannot_be_read():
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PAGE, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    seen = json.loads(done.stdout.strip().splitlines()[-1])
    assert seen["out"] == "listed" and seen["asked"] == "/activity/integrity", seen
    held = {"hidden": False, "state": "loading", "busy": "true", "text": "Reading the audit log’s integrity…Copy",
            "hold": ["true"]}
    assert seen["held"] == held and seen["heldAgain"] == held, seen
    drawn = seen["drawn"]
    assert (drawn["hidden"], drawn["state"], drawn["busy"], drawn["hold"]) == (False, "clean", None, []), drawn
    assert drawn["text"].startswith("The audit log is sealed"), drawn
    gone = {"hidden": True, "state": None, "busy": None, "text": "", "hold": []}
    assert seen["failed"] == gone and seen["reset"] == gone, seen
    assert seen["blocked"] == dict(gone, asked=False), seen
