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


def test_a_name_in_a_sentence_opens_a_card_where_the_account_is_known_and_is_plain_text_where_not():
    got = _node("""
const said = [People.name('ada', 'a1'), People.name("the server's operator"), People.name('gone', null)];
out(said.map((n) => [n.textContent, marks(n)]));
""")
    assert got == [["ada", {"name": "ada", "id": "a1"}], ["the server's operator", {}], ["gone", {}]]


def test_a_chip_drawn_from_a_template_string_can_leave_the_press_to_its_row():
    got = _node("""
const at = document.createElement('div');
document.body.appendChild(at);
for (const [id, options] of [['a1', { row: true }], ['b2', undefined]]) {
    const span = document.createElement('span');
    People.placeholder({ id, username: id }, options).replace(/([a-z-]+)="([^"]*)"/g,
        (all, name, value) => { span.setAttribute(name, value); return all; });
    at.appendChild(span);
}
People.hydrate(at);
out(at.children.map(marks));
""")
    assert got == [{"name": "a1", "id": "a1", "row": "1"}, {"name": "b2", "id": "b2"}]


def test_a_name_without_an_account_says_that_it_was_not_recorded_and_not_that_there_is_none():
    """Whether somebody has the name is not the entry's to say, and the page does not know."""
    got = _node("out([People.chip({ username: 'typed' }).title, People.chip({ id: 'a1', username: 'ada' }).title]);")
    assert "account not recorded" in got[0] and "not recorded" not in got[1]
    assert "no account" not in _code("people.js")
    assert "This entry does not say which account it was." in CARD and "no account" not in _code("person-card.js")


# Every script that names a person, by how many names of its own it marks beside the chips (which mark themselves): one
# lost is a list whose names open nothing.
@pytest.mark.parametrize("script,marked", [
    ("app.js", {"People.card(": 2, "People.cardMarks(": 2, "People.name(": 8, "row: true }": 4}),
    ("account-pages.js", {"window.People.card(": 1, "{ plain: true }": 1}),
    ("activity.js", {"window.People.card(": 1, " People.card(": 1, "row: true }": 2}),
    ("chat.js", {"People.card(": 3, "People.name(": 1}),
    ("chat-picker.js", {"People.name(": 1}),
    ("rooms.js", {"People.card(": 1}),
    ("people.js", {"text.appendChild(card(el(": 1}),                  # the row of whoever is looked for
    ("search.js", {"window.PersonCard.open(": 1}),
    ("settings-decoys.js", {"People.name(": 1}),
    ("settings-erase.js", {"People.name(": 2}),
    ("settings-removal.js", {"People.name(": 2}),
    ("settings-retention.js", {"People.name(": 1}),
    ("settings-signin.js", {"People.name(": 1}),
    ("settings-sso.js", {"People.name(": 1}),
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


# An answer is kept for a minute: after each of these the person's next card is asked for again. The others are tried
# where they stand: one's own details, photo and contacts (test_person_details_page.py, test_profile_photo_page.py,
# test_account_pages.py).
@pytest.mark.parametrize("request_made,whose", [
    ("apiRequest('/users/' + encodeURIComponent(userId) + '/photo', { method: 'DELETE' });", "userId"),
    ("body: JSON.stringify(changes)\n                });", "userId"),
], ids=["a photo removed", "Edit user"])
def test_a_person_changed_here_has_their_card_asked_for_again(request_made, whose):
    code = _code("app.js")
    assert code.count(request_made) == 1, request_made
    after = code.split(request_made)[1]
    said = re.search(r"\bshow(Success|HeldChange)\(|\bcatch\b", after).start()
    assert f"if (window.PersonCard) PersonCard.forget({whose});" in after[:said]


def test_a_new_address_of_ones_own_has_the_card_asked_for_again():
    """Changed at once, and confirmed with the code sent to it (static/js/account-window.js)."""
    code = _code("account-window.js")
    taken = code[code.index("function addressIs(user) {"):]
    assert "if (window.PersonCard) PersonCard.forget(currentUser.id);" in taken[:taken.index("\n    }\n")]
    for request_made in ("JSON.stringify({ current_password: current, email: email || null }) }) };",
                         "apiRequest('/users/me/confirm-email-change', {"):
        assert code.count(request_made) == 1, request_made
        after = code.split(request_made)[1]
        assert "addressIs(user);" in after[:after.index("said:")]


def test_a_sign_out_forgets_the_cards_before_the_next_person():
    code = _code("app.js")
    assert code.count("PersonCard.reset()") == 1
    assert "window.addEventListener('dockvault:signed-in', reset)" in CARD
