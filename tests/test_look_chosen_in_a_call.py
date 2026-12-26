"""Another look (Classic, Console) chosen while a call goes on or rings, or while something else would be lost
(static/js/theme.js setUi).

The look comes with a reload of the page, and a reload leaves the call: both sides lost it, without a word. A message
not sent and an upload on its way went as quietly. The page now stays, says why and that the look comes at its next
load, and keeps the choice, on the server too. The page's own code runs here under Node; tests/test_ui_look_in_a_call.py
presses it in a real call, tests/test_ui_kept_for_the_person.py beside a message and an upload."""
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


SAID = "An upload is not finished yet."


def test_a_look_waits_for_what_would_go_with_the_page_and_says_what_it_is():
    """It is said at the press, before the server has saved the choice. Mutations: not asked at the press, the reason
    not said: caught."""
    pressed, out, after = _run(f"""
    window.goesWithThePage = () => '{SAID}';
    look.setUi('v1'); out.push(told()); answer(); if (cap) cap(); await settle(); out.push(told());
    window.goesWithThePage = () => '';
    look.setUi('v1'); answer(); await settle(); out.push(told());""")
    assert pressed == out, "it is said at once, and once"
    assert (out["loads"], out["said"], out["saved"], out["kept"]) == (0, [f"{SAID} {LATER}"], ["v1"], "v1")
    assert after["loads"] == 1, "nothing is left to lose, and the choice pressed again loads the page"


def test_something_begun_before_the_reload_keeps_the_page():
    """Mutation: it is asked only at the press: caught."""
    out, = _run(f"""
    look.setUi('v1');
    window.goesWithThePage = () => '{SAID}';     // while the server still saves the choice
    answer(); await settle(); out.push(told());""")
    assert (out["loads"], out["said"], out["kept"]) == (0, [f"{SAID} {LATER}"], "v1")


def test_a_call_is_said_first_and_needs_no_reason():
    out, = _run(f"""
    window.goesWithThePage = () => '{SAID}'; two.on = true;
    look.setUi('v1'); await settle(); out.push(told());""")
    assert (out["loads"], out["said"]) == (0, [LATER])


def test_the_same_choice_pressed_again_after_the_call_loads_the_page():
    out, = _run("""
    two.on = true; look.setUi('v1'); answer(); await settle();
    two.on = false; look.setUi('v1'); answer(); await settle(); out.push(told());""")
    assert (out["loads"], out["said"], out["kept"]) == (1, [LATER], "v1")


def _in_the_app(steps):
    """What app.js says would go with the page, and the account's look put on at the sign-in, the same way."""
    app = (ROOT / "static/js/app.js").read_text(encoding="utf-8")
    functions = "\n".join(app[app.index(f"function {name}("):].split("\n}\n", 1)[0] + "\n}"
                          for name in ("goesWithThePage", "applyAccountLook"))
    return _run("""
    const uploadManager = { preparing: new Map(), items: new Map() }, _downloadsOfThisSession = new Set();
    const chat = { waits: false, unsent: () => chat.waits };
    const Calls = two;
    const upload = (status) => { uploadManager.items.clear(); if (status) uploadManager.items.set('a', { status }); };
    """ + functions + steps)


def test_what_would_go_with_the_page():
    """An upload in any state but the ones a reload changes nothing for. Mutations: a state taken from the list, the
    files still being prepared or the downloads not asked about: caught."""
    message, states, preparing, download, nothing, moving, moved = _in_the_app("""
    out.push(goesWithThePage());                 // the chat's script did not come: nothing is known of it
    window.Chat = chat; chat.waits = true; out[0] = [out[0], goesWithThePage()]; chat.waits = false;
    out.push(['queued', 'uploading', 'pausing', 'paused', 'completing', 'waiting', 'asks', 'done', 'error',
        'needs-file', 'skipped'].filter((s) => { upload(s); return goesWithThePage() === 'An upload is not finished yet.'; }));
    upload(); uploadManager.preparing.set('v/', 1); out.push(goesWithThePage()); uploadManager.preparing.clear();
    _downloadsOfThisSession.add(1); out.push(goesWithThePage()); _downloadsOfThisSession.clear();
    out.push(goesWithThePage());
    uploadManager.items.set('a', { status: 'removing', doing: 'Moving' }); out.push(goesWithThePage());
    uploadManager.items.set('a', { status: 'done', doing: 'Moving' }); out.push(goesWithThePage());""")
    assert message == ["", "You have a message that is not sent yet."]
    assert states == ["queued", "uploading", "pausing", "paused", "completing", "waiting", "asks"]
    assert (preparing, download, nothing) == (SAID, "A download is not finished yet.", "")
    assert (moving, moved) == ("Files are still being copied or moved.", "")


def test_the_accounts_look_at_the_sign_in_waits_for_it_too():
    """The page is already shown while the account's choices are read. Mutation: it is not asked: caught."""
    out = _in_the_app("""
    window.Chat = chat; chat.waits = true;
    out.push([applyAccountLook({ ui: 'v1' }), did.loads, kept.ui]);
    chat.waits = false; out.push([applyAccountLook({ ui: 'v1' }), did.loads, kept.ui]);""")
    assert out == [[False, 0, "v1"], [True, 1, "v1"]]


def test_the_accounts_look_at_the_sign_in_waits_for_every_call():
    """A group call, and one that rings, as well as a call between two. Mutation: asked of the calls between two
    alone, as it was: caught."""
    out = _in_the_app("""
    window.Chat = chat;
    for (const [there, gone] of [
        [() => { two.on = true; }, () => { two.on = false; }],
        [() => { group.on = true; }, () => { group.on = false; }],
        [() => { two._state.incoming.set('c', {}); }, () => { two._state.incoming.clear(); }]]) {
        there(); out.push([applyAccountLook({ ui: 'v1' }), did.loads, kept.ui]); gone();
    }
    out.push([applyAccountLook({ ui: 'v1' }), did.loads]);""")
    assert out == [[False, 0, "v1"]] * 3 + [[True, 1]]


@pytest.mark.parametrize("ends", ["answer();", "cap();"], ids=["the server answers", "it does not"])
def test_without_a_call_the_page_is_loaded_with_the_new_look(ends):
    before, after = _run(f"""
    look.setUi('v2'); look.setUi('v1'); await settle(); out.push(told());
    {ends} await settle(); out.push(told());""")
    assert before["loads"] == 0 and before["saved"] == ["v1"], "it waits for the choice to be saved"
    assert (after["loads"], after["said"], after["kept"]) == (1, [], "v1")
