"""Another look (Classic, Console) chosen while a call goes on or rings (static/js/theme.js setUi).

The look comes with a reload of the page, and a reload leaves the call: both sides lost it, without a word. The page
now stays, says that the look comes at its next load, and keeps the choice, on the server too. The page's own code
runs here under Node; tests/test_ui_look_in_a_call.py presses it in a real call."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
LATER = "The new look shows the next time the page is loaded."

PAGE = r"""
const fs = require('fs');
const kept = { ui: 'v2' };
const did = { loads: 0, said: [], saved: [] };
let answer = null, cap = null;
global.localStorage = { getItem: (k) => (k in kept ? kept[k] : null), setItem: (k, v) => { kept[k] = v; } };
const button = (ui) => ({ ui, on: false, getAttribute: () => ui, setAttribute: () => {}, removeAttribute: () => {},
    addEventListener: () => {}, classList: { toggle(_name, on) { this.on = on; } } });
const choices = [button('v1'), button('v2')];
const plain = () => ({ setAttribute: () => {}, removeAttribute: () => {}, addEventListener: () => {}, style: {},
    classList: { toggle: () => {}, add: () => {}, remove: () => {} }, appendChild: () => {}, querySelector: () => null });
global.document = { documentElement: plain(), getElementById: () => plain(), createElement: plain, body: plain(),
    querySelector: () => null, querySelectorAll: (q) => (q.startsWith('.ui-choice') ? choices : []) };
const two = { on: false, _state: { incoming: new Map() }, inCall: () => two.on };
const group = { on: false, inCall: () => group.on };
global.window = { location: { reload: () => { did.loads += 1; } }, Calls: two, GroupCalls: group,
    saveUserPreference: (p) => { did.saved.push(p.ui); return new Promise((ok) => { answer = ok; }); } };
global.showToast = (text) => did.said.push(text);
global.setTimeout = (fn) => { cap = fn; return 1; };
(0, eval)(fs.readFileSync('static/js/theme.js', 'utf8'));
const settle = async () => { for (let i = 0; i < 6; i++) await new Promise((done) => setImmediate(done)); };
const look = window.themeManager;
const marked = () => choices.filter((c) => c.classList.on).map((c) => c.ui);
const told = () => ({ ...did, said: [...did.said], saved: [...did.saved], kept: kept.ui, marked: marked() });
(async () => {
    const out = [];
%s
    console.log(JSON.stringify(out));
})();
"""


def _run(steps):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    ran = subprocess.run([node, "-e", PAGE % steps], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                         timeout=60)
    assert ran.returncode == 0, ran.stderr
    return json.loads(ran.stdout.splitlines()[-1])


@pytest.mark.parametrize("going", ["two.on = true;", "group.on = true;", "two._state.incoming.set('1', {});"],
                         ids=["a call", "a group call", "a call that rings"])
def test_a_look_chosen_in_a_call_waits_for_the_next_load(going):
    chosen, still, back = _run(going + """
    look.setUi('v1'); out.push(told());
    answer(); if (cap) cap(); await settle(); out.push(told());
    look.setUi('v2'); answer(); await settle(); out.push(told());""")
    assert chosen == {"loads": 0, "said": [LATER], "saved": ["v1"], "kept": "v1", "marked": ["v1"]}
    assert still == chosen, "the page was loaded in the call after all"
    # The look on the screen chosen again: that is kept, and there is nothing to say.
    assert back == {"loads": 0, "said": [LATER], "saved": ["v1", "v2"], "kept": "v2", "marked": ["v2"]}


def test_a_call_that_begins_before_the_reload_keeps_the_page():
    out, = _run("""
    look.setUi('v1');
    two._state.incoming.set('1', {});            // it rings while the server still saves the choice
    answer(); await settle(); out.push(told());""")
    assert (out["loads"], out["said"], out["kept"]) == (0, [LATER], "v1")


def test_the_same_choice_pressed_again_after_the_call_loads_the_page():
    out, = _run("""
    two.on = true; look.setUi('v1'); answer(); await settle();
    two.on = false; look.setUi('v1'); answer(); await settle(); out.push(told());""")
    assert (out["loads"], out["said"], out["kept"]) == (1, [LATER], "v1")


@pytest.mark.parametrize("ends", ["answer();", "cap();"], ids=["the server answers", "it does not"])
def test_without_a_call_the_page_is_loaded_with_the_new_look(ends):
    before, after = _run(f"""
    look.setUi('v2'); look.setUi('v1'); await settle(); out.push(told());
    {ends} await settle(); out.push(told());""")
    assert before["loads"] == 0 and before["saved"] == ["v1"], "it waits for the choice to be saved"
    assert (after["loads"], after["said"], after["kept"]) == (1, [], "v1")
