"""A dialog a script makes is made by Dialogs.build (static/js/dialogs.js), which gives it a header with a named X, a
body and a footer. The box alone has no padding, so one made by hand with its text straight in it touches the edges.

The files below still make theirs by hand; a file leaves the list when it is moved, and none is added."""
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
JS = ROOT / "static" / "js"
NOT_MOVED_YET = {"account-pages.js", "app.js", "chat-picker.js", "chat.js", "compliance.js", "profile-photo.js", "push.js"}
MADE = re.compile(r"""(class="modal-content|(?:el|_el|h|node)\([^)]*['"]modal-content|className = ['"]modal-content)""")


def test_only_the_builder_makes_a_dialogs_box():
    by_hand = {p.name for p in JS.glob("*.js") if MADE.search(p.read_text(encoding="utf-8"))} - {"dialogs.js"}
    assert by_hand == NOT_MOVED_YET, "make a dialog with Dialogs.build; take a file off the list once it is moved"


def test_the_rooms_and_the_two_one_time_dialogs_are_made_by_the_builder():
    rooms = (JS / "rooms.js").read_text(encoding="utf-8")
    assert "modal-content" not in rooms and rooms.count("Dialogs.build({") == 5
    link = rooms[rooms.index("function showLink("):]
    link = link[:link.index("\n    }\n")]                        # an invitation's link, told once
    assert "Dialogs.build({" in link and "once: true" in link and "dialog.saved()" in link
    app = (JS / "app.js").read_text(encoding="utf-8")
    for name in ("showTempCredsModal", "_showResetLinkModal"):
        body = app[app.index(f"function {name}("):]
        body = body[:body.index("\n}\n")]
        assert "Dialogs.build({" in body and "once: true" in body and "dialog.saved();" in body, name


class _Dialogs(HTMLParser):
    """Each dialog of the page, with the part of the page it stands in."""
    ALONE = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}

    def __init__(self):
        super().__init__()
        self.around, self.found = [], {}

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        names = (attrs.get("class") or "").split()
        if "modal" in names:
            self.found[attrs.get("id")] = [who for _, who in self.around if who]
        if tag not in self.ALONE:
            part = {"content-section", "tab-content", "vault-tab-content"} & set(names)
            self.around.append((tag, attrs.get("id") if part else None))

    def handle_startendtag(self, tag, attrs):
        """An SVG's own shapes: nothing stands in them."""

    def handle_endtag(self, tag):
        # As a browser does: up to the one it ends, and an end without a beginning ends nothing.
        for n in range(len(self.around) - 1, -1, -1):
            if self.around[n][0] == tag:
                del self.around[n:]
                return


def test_no_dialog_stands_in_a_section_of_the_page():
    """A section that is not shown hides what stands in it: a dialog asked for from another page (mixed Paste and Move
    in chats, a sending profile) opened, held the keyboard and could not be seen."""
    page = _Dialogs()
    page.feed((ROOT / "static" / "index.html").read_text(encoding="utf-8"))
    assert page.around == [] and len(page.found) > 40, "the page was not read to its end"
    assert {name: where for name, where in page.found.items() if where} == {}


OPEN = r"""
const { Document, Element } = require('./tests/js/mini_dom.js');
const vm = require('vm'), fs = require('fs');
const document = new Document();
Element.prototype.checkVisibility = function () {                 // as a browser answers it: nothing hidden around it
    for (let el = this; el; el = el.parentNode) if (el.style && el.style.display === 'none') return false;
    return true;
};
const watchers = [];
const window = { addEventListener() {}, document };
const getComputedStyle = (el) => ({ display: el.style.display || 'block', zIndex: '1' });
window.getComputedStyle = getComputedStyle;
const context = vm.createContext({ window, document, console, Node: { ELEMENT_NODE: 1 }, setTimeout, clearTimeout,
    MutationObserver: class { constructor(f) { watchers.push(f); } observe() {} disconnect() {} },
    requestAnimationFrame: (f) => f(), getComputedStyle });
context.addEventListener = () => {};
vm.runInContext(fs.readFileSync('static/js/dialogs.js', 'utf8'), context);
const make = (id, into) => { const el = document.createElement('div'); el.id = id; into.appendChild(el); return el; };
const section = make('section', document.body), inside = make('inside', section);
const beside = make('beside', document.body);
for (const dialog of [inside, beside]) dialog.className = 'modal active';
const top = () => { const el = window.Dialogs.top(); return el && el.id; };
const out = { both: top() };
beside.className = 'modal'; out.inside = top();
section.style.display = 'none'; out.unseen = top();
beside.className = 'modal active'; out.beside = top();
beside.hidden = true; out.hidden = top();
delete Element.prototype.checkVisibility; out.anOlderBrowser = top();
console.log(JSON.stringify(out));
"""


def test_a_dialog_that_cannot_be_seen_is_not_the_one_on_top():
    """It took Escape and Tab for itself, and what was on the screen could not be used."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=OPEN, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    assert json.loads(done.stdout.strip().splitlines()[-1]) == {
        "both": "beside", "inside": "inside", "unseen": None, "beside": "beside", "hidden": None,
        "anOlderBrowser": "inside"}


KEPT = OPEN[:OPEN.index("const section = ")] + r"""
const tell = (el) => watchers.forEach((f) => f([{ type: 'attributes', target: el }]));
const dialog = make('one', document.body), field = document.createElement('input');
dialog.className = 'modal';
dialog.querySelectorAll = (what) => (what.includes('input') ? [field] : []);
field.type = 'text'; field.value = 'an address';
const out = {};
dialog.className = 'modal active'; tell(dialog);
out.untouched = window.Dialogs.hasEdits(dialog);
field.value = 'another'; out.typed = window.Dialogs.hasEdits(dialog);
dialog.className = 'modal'; tell(dialog);
out.closed = window.Dialogs.hasEdits(dialog);
dialog.className = 'modal active'; tell(dialog);
out.again = window.Dialogs.hasEdits(dialog);
field.value = 'a third'; out.typedAgain = window.Dialogs.hasEdits(dialog);
console.log(JSON.stringify(out));
"""


def test_what_the_fields_held_goes_with_the_dialog():
    """It waited in the page's memory for the next opening, a link's whole address among it."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=KEPT, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    assert json.loads(done.stdout.strip().splitlines()[-1]) == {
        "untouched": False, "typed": True, "closed": False, "again": False, "typedAgain": True}
