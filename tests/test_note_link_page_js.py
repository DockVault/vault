"""A public link to an encrypted note, from both ends (static/js/note-links-encrypted.js for its owner,
static/js/note-link.js for a visitor), run in Node by tests/js/note_link_page.js with the page's own crypto library."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit]

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests" / "js" / "note_link_page.js"
NOTE = ["plan", "buy bread\n<b>two</b>", "for you"]
NOTHING = ["", "", ""]
READ = {"first": "reveal", "seen": "content", "note": NOTE, "words": "", "views": 1}
CUT = ("The address of this link is not complete, or something was added to it. Copy the whole address from the "
       "message you got, and open it again.")
CANNOT = "This browser cannot open this note. Use a current browser, and an address that begins with https."
OTHER = ("This link was made for a note that only people with the whole link can read, and what came is another one. "
         "It is not shown. Tell the person who sent you the link.")
CHANGED = ("This note does not open. The link is not the one you were sent, or somebody changed the note. Ask for a "
           "new link.")


@pytest.fixture(scope="module")
def seen() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's scripts cannot be skipped into passing"
    done = subprocess.run([node, str(HARNESS)], capture_output=True, text=True, timeout=120, encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def _refused(words, first="notice", views=0):
    return {"first": first, "seen": "notice", "note": NOTHING, "words": words, "views": views}


# ---- its owner -----------------------------------------------------------------------------------------------------

def test_the_key_of_a_link_is_in_nothing_the_server_is_sent(seen):
    """Mutation: the key put beside the copy in the request."""
    assert seen["made"] == {"parts": ["id", "key", "sealed"], "sealed": ["key", "key_sha384", "text"], "key": True,
                            "name": True, "sent": False}


def test_the_owners_list_shows_the_title_once_the_key_is_open(seen):
    """And none of the server's own words before. A link that is not encrypted is shown as it came."""
    owner = seen["owner"]
    closed = {"title": "", "body": "", "message": None, "sealedState": "closed"}
    assert owner["closed"] is True and owner["before"] == closed
    assert owner["after"] == dict(zip(("title", "body", "message"), NOTE), sealedState="")
    assert owner["same"] is True and owner["told"] == [1]       # the address can be shown again, whole
    assert owner["plain"] == {"title": "old", "body": "one", "message": "hello", "sealedState": ""}


def test_another_copy_under_a_links_id_is_never_shown_as_it(seen):
    """Mutations: what was opened kept without its wrapped key; the text not compared with what the wrap names."""
    owner = seen["owner"]
    failed = {"title": "", "body": "", "message": None, "sealedState": "failed", "failed": "WRAP_FAILED"}
    assert owner["swapped"] == [True, ""]
    assert owner["another"] == [failed, ""] and owner["mixed"] == [failed, ""]


def test_locking_the_key_closes_the_links(seen):
    """Also those that were being opened. Mutation: forget() without raising the turn."""
    assert seen["owner"]["locked"] == ["closed", ""] and seen["owner"]["lockedMidway"] is True


def test_the_message_is_as_long_as_the_server_allows_one(seen):
    """The server cannot count an encrypted one. Counted in characters, as it does: a face is one."""
    assert seen["message"] == [{"refused": "The message can be at most 500 characters."}, True]


# ---- a visitor -----------------------------------------------------------------------------------------------------

def test_a_visitor_reads_the_note_and_the_key_leaves_the_address_bar(seen):
    """The view is spent on a click, as with any other link, and the key is in no request."""
    got = seen["visitor"]
    assert got["first"] == "reveal" and got["seen"] == "content" and got["note"] == NOTE
    assert got["address"] == "" and got["inRequests"] is False
    assert got["asked"] == [["address", "/l/tokentoken"], ["/note-links/tokentoken/redeem", {"peek": True}],
                            ["/note-links/tokentoken/redeem", {}]]


def test_a_note_leaves_the_page_when_its_address_is_opened_once_more(seen):
    """It is shown again after another press, and until then it is nowhere in the page. Mutation: the note only hidden:
    caught."""
    assert seen["visitor"]["again"] == {"seen": "reveal", "note": ["", "", ""], "views": 1}


def test_words_beside_an_encrypted_copy_are_not_shown_as_the_owners(seen):
    """The message is in the copy. Mutation: the one the server sends beside it kept."""
    assert seen["visitor"]["beside"] == ""


def test_a_pin_is_asked_first(seen):
    assert seen["pin"] == ["secret-form", "secret-form", "That PIN is incorrect. Please try again.", "content", NOTE]


@pytest.mark.parametrize("cut", ["none", "some", "more", "somebody", "pin"])
def test_an_address_that_is_not_whole_is_told_before_a_view_is_spent(seen, cut):
    """And before a PIN is asked for."""
    assert seen["cut"][cut] == _refused(CUT)


def test_the_whole_link_pasted_into_the_same_tab_opens(seen):
    """Only what follows the # changes then, and the browser does not load the page again."""
    assert seen["cut"]["then"] == ["reveal", ""]


def test_an_answer_to_an_earlier_address_is_not_shown(seen):
    """The note was asked for with one address, and another was opened in the tab before it was there."""
    assert seen["earlier"] == ["reveal", NOTHING, 1]


def test_what_was_put_behind_the_address_does_not_keep_the_note_closed(seen):
    """A full stop, a bracket, a tracker's words: none can be of a key. Mutation: not cut off."""
    assert seen["added"] == [READ] * 6


def test_a_key_that_came_in_the_path_is_never_sent_on(seen):
    """Some mail filters write %23 for the #. The first request, for the page, has it then; no later one does, and the
    address bar is cleaned of it, also where a % behind it cannot be decoded, another # follows or it stands behind a
    question mark. Mutations: the path not cut at the #, cut after it was decoded, one %25 only, not cleaned."""
    asks = [["address", "/l/tokentoken"], ["/note-links/tokentoken/redeem", {"peek": True}],
            ["/note-links/tokentoken/redeem", {}]]
    for one in ("once", "twice", "four times", "added", "a stray sign", "half a sign", "twice and a stray sign",
                "and another #", "behind a ?"):
        assert seen["path"][one] == {**READ, "asked": asks}, one
    assert seen["path"]["some"] == {**_refused(CUT), "asked": asks[:2]}


def test_a_stray_sign_in_the_path_does_not_stop_the_page(seen):
    """It was "Loading" for ever. The server says that there is no such link."""
    assert seen["path"]["stray"]["asked"][0][0] == "/note-links/tokentoken%25/redeem"


def test_a_browser_that_cannot_decrypt_is_told_before_a_view_is_spent(seen):
    assert seen["noCrypto"] == _refused(CANNOT)


def test_a_browser_that_fails_half_way_is_not_told_that_the_note_was_changed(seen):
    assert seen["failsHalfWay"] == _refused(CANNOT, "reveal", 1)


def test_an_address_with_a_key_shows_nothing_that_was_not_encrypted(seen):
    """Whoever holds such an address was sent an encrypted note. A server that answers with readable words instead
    would have them taken for the sender's. Mutation: the key ignored where the server says the link has none."""
    assert seen["lies"]["plain"] == _refused(OTHER) == seen["lies"]["plainPin"]
    assert seen["lies"]["plainAfter"] == _refused(OTHER, "reveal", 1)


@pytest.mark.parametrize("lie", ["another", "anotherId", "rubbish"])
def test_another_copy_does_not_open(seen, lie):
    assert seen["lies"][lie] == _refused(CHANGED, "reveal", 1)


def test_a_copy_of_a_later_version_says_so(seen):
    assert seen["later"] == _refused("This note was shared by a newer version of DockVault than this page. Reload the "
                                     "page and open the whole link again.", "reveal", 1)


def test_the_links_there_were_open_as_before(seen):
    """Also where something else follows the #, and where an older server says nothing of encryption."""
    old = {"first": "reveal", "seen": "content", "note": ["old", "one", "hello"], "words": "", "views": 1}
    assert seen["old"] == [old, old, {**old, "note": ["forged", "pay here", ""]}]


def test_the_page_loads_the_whole_library_before_its_own_script():
    """What the library is made of too: without those files it opens nothing (the harness runs what the page names)."""
    html = (ROOT / "static" / "note-link.html").read_text(encoding="utf-8")
    scripts = re.findall(r'<script src="/static/js/([\w-]+)\.js\?h=\w+" integrity="sha384-[^"]{64}" defer></script>',
                         html)
    assert set(scripts[-4:-2]) == {"crypto_suites", "crypto_providers"} and scripts[-2:] == ["ecc_crypto", "note-link"]
