"""The names that open a person's card (static/js/people.js marks them, static/js/person-card.js opens it), offline.

A name is marked with what the page already shows (the username, the account's id, the photo's version) and nothing
more. A name drawn from a template string carries the same marks, escaped. A person whose name the server withheld is
not marked, so no card is asked for. What the card does is tests/test_ui_person_card.py, in a browser.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
JS = ROOT / "static" / "js"
CARD = (JS / "person-card.js").read_text(encoding="utf-8")

PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const { readFileSync } = require('fs');
(0, eval)(readFileSync('static/js/people.js', 'utf8'));
const marks = (node) => Object.fromEntries(['name', 'id', 'photo', 'gone', 'plain', 'row']
    .filter((k) => node.hasAttribute('data-card-' + k)).map((k) => [k, node.getAttribute('data-card-' + k)]));
const out = (value) => console.log(JSON.stringify(value));
"""


def _node(body):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PRELUDE + body, capture_output=True, text=True, encoding="utf-8",
                          timeout=60, cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def _code(name):
    """The file without its comments."""
    text = (JS / name).read_text(encoding="utf-8")
    return re.sub(r"(?m)^\s*//.*$", "", re.sub(r"/\*.*?\*/", "", text, flags=re.S))


def test_a_chip_carries_what_the_page_already_shows_and_nothing_more():
    got = _node("""
const person = { id: 'a1', username: 'ada', photo: 'v7', email: 'ada@example.com', phone: '+30 1', full_name: 'Ada L' };
const chip = People.chip(person);
out([marks(chip), marks(People.chip(person, { nameless: true })), marks(People.chip(person, { card: false })),
     marks(People.chip({ username: 'typed' })), marks(People.chip({ id: 'b2', username: 'bob', deleted: true })),
     marks(People.chip({ id: 'c3', display_name: 'Someone from outside' })), marks(People.chip(null)),
     ['email', 'phone', 'full_name', 'full-name'].some((k) => chip.hasAttribute('data-card-' + k))]);
""")
    assert got[0] == {"name": "ada", "id": "a1", "photo": "v7"}
    assert got[1] == got[2] == {}, "a picture alone, or a name said to open none, opens no card"
    assert got[3] == {"name": "typed"}
    assert got[4] == {"name": "bob", "id": "b2", "gone": "1"}
    assert got[5] == got[6] == {}, "a name the server withheld opens nothing"
    assert not got[7]


def test_the_marks_of_a_template_string_are_the_same_and_escaped():
    got = _node(r"""
const nasty = '"><img src=x onerror=alert(1)>&';
const text = People.cardMarks({ id: nasty, username: nasty, photo: "v'1" }, { row: true, plain: true });
out([text, People.cardMarks({ id: 'a1' }), People.cardMarks(null),
     marks(People.card(document.createElement('span'), { id: 'a1', username: 'ada' }, { plain: true, row: true }))]);
""")
    safe = "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;&amp;"
    assert got[0] == (f' data-card-name="{safe}" data-card-id="{safe}" data-card-photo="v\'1" data-card-plain="1"'
                      ' data-card-row="1"')
    assert got[1] == got[2] == ""
    assert got[3] == {"name": "ada", "id": "a1", "plain": "1", "row": "1"}


# Every script that names a person, by how many names of its own it marks beside the chips (which mark themselves): one
# lost is a list whose names open nothing.
@pytest.mark.parametrize("script,marked", [
    ("app.js", {"People.card(": 5, "People.cardMarks(": 3}),
    ("account-pages.js", {"window.People.card(": 1, "{ plain: true }": 1}),
    ("activity.js", {"window.People.card(": 1}),
    ("chat.js", {"People.card(": 4}),
    ("rooms.js", {"People.card(": 3}),
    ("search.js", {"window.PersonCard.open(": 1}),
])
def test_each_page_marks_its_names(script, marked):
    code = _code(script)
    assert {words: code.count(words) for words in marked} == marked, script


def test_the_card_parses_no_markup_and_asks_only_its_own_route():
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "createContextualFragment"):
        assert sink not in CARD, sink
    asked = re.findall(r"(?:apiRequest|fetch)\(([^,)]*)", _code("person-card.js"))
    assert asked == ["`/people/${encodeURIComponent(id"]
    assert "localStorage" not in CARD and "sessionStorage" not in CARD, "an answer is kept in the page's memory alone"


def test_a_sign_out_forgets_the_cards_before_the_next_person():
    code = _code("app.js")
    assert code.count("PersonCard.reset()") == 1
    assert "window.addEventListener('dockvault:signed-in', reset)" in CARD
