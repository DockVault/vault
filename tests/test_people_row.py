"""One row for a person wherever somebody is looked for or chosen (static/js/people.js), offline.

  * the row: the photo or the initials, the name, and below it what tells people apart; every word goes in as text;
  * every place that looks for a person uses it, and the lists that places drew themselves are gone.
How it behaves under the keys and the pointer is tests/test_ui_people_search.py, in a browser.
"""
import re
from pathlib import Path

import pytest

from test_person_card_page import _code, _node

pytestmark = pytest.mark.unit

STATIC = Path(__file__).resolve().parents[1] / "static"


def test_the_row_says_who_it_is_and_what_tells_them_apart():
    got = _node("""
const said = (person, options) => {
    const row = People.row(person, options);
    const line = row.querySelector('.person-row-sub');
    return [row.tagName, row.querySelector('.person-row-name').textContent, line && line.textContent,
            row.querySelector('.person-avatar').getAttribute('data-initials')];
};
const bob = { id: 'b', username: 'bob', full_name: 'Bob Low' };
out([said(bob), said(bob, { say: 'bob@example.com' }), said({ id: 'c', username: 'cy' }),
     said({ id: 'd', username: 'dee', full_name: 'dee' }), said({ id: 'e', username: 'eve' }, { say: 'Contact' }),
     said(bob, { box: 'checkbox' }), People.row(bob, { box: 'radio' }).querySelector('input').value]);
""")
    assert got == [["DIV", "bob", "Bob Low", "BO"], ["DIV", "bob", "Bob Low \u00b7 bob@example.com", "BO"],
                   ["DIV", "cy", None, "CY"], ["DIV", "dee", None, "DE"], ["DIV", "eve", "Contact", "EV"],
                   ["LABEL", "bob", "Bob Low", "BO"], "b"]


def test_what_somebody_wrote_goes_in_as_text():
    """Mutation: the second line written as HTML: caught here and in the browser."""
    got = _node("""
const bad = '<img src=x onerror=alert(1)>';
const row = People.row({ id: 'x', username: bad, full_name: bad + '!' }, { say: bad + '@example.com' });
const chip = People.picked({ id: 'x', username: bad }, () => {});
out([row.querySelectorAll('img').length, chip.querySelectorAll('img').length,
     row.querySelector('.person-row-name').textContent, row.querySelector('.person-row-sub').textContent]);
""")
    bad = "<img src=x onerror=alert(1)>"
    assert got == [0, 0, bad, f"{bad}! \u00b7 {bad}@example.com"]
    part = _code("people.js")
    assert "innerHTML" not in part and "insertAdjacentHTML" not in part


def test_a_full_name_stands_in_a_direction_of_its_own_wherever_words_follow_it():
    """What it does in a browser: tests/test_ui_people_search.py."""
    row = _code("people.js")
    row = row[row.index("    function row("):row.index("    function picked(")]
    assert "const part = el('bdi');" in row
    for script in ("chat.js", "search.js"):
        assert "el('bdi', null, full)" in _code(script), script


# The scripts of the places where somebody is looked for or chosen.
PLACES = {
    "app.js": "sharing, a vault's access, departments, share tags, notes, a test email and an email to people",
    "chat.js": "the search beside the chats, a new group and its people",
    "rooms.js": "adding somebody to a room, handing a room over",
    "activity.js": "the filter by person",
    "compliance.js": "whose data a case, a hold or an erasure is about",
    "client_task_admin.js": "who a client's task goes to",
}


def test_every_place_that_looks_for_a_person_uses_the_one_part():
    """A new list of people is drawn by People.row, People.search or People.choice, never by the place itself."""
    calls = re.compile(r"People\.(?:row|search|choice)\(")
    assert {name for name in PLACES if not calls.search(_code(name))} == set()
    drawn = re.compile(r"(?:className|classList\.add\(|class=|el\('\w+',).{0,20}person-row")
    assert [p.name for p in sorted((STATIC / "js").glob("*.js")) if drawn.search(_code(p.name))] == ["people.js"]


def test_the_lists_that_places_drew_themselves_are_gone():
    everything = "\n".join(p.read_text(encoding="utf-8") for p in
                           [*(STATIC / "js").glob("*.js"), *(STATIC / "css").glob("*.css"), STATIC / "index.html"])
    for old in ("pick-results", "pick-email", "share-tag-user-result", "chat-people-row", "act-ta-person",
                "rooms-pick-face", "rooms-pick-address"):
        assert old not in everything, old
